package bridge

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"dragon/teamserver/internal/models"
)

const (
	modeCMD   byte = 0x01
	modeEVENT byte = 0x02

	maxFrameSize  = 2 * 1024 * 1024 // 2MB max response
	connectRetry  = 10
	retryInterval = 1 * time.Second
	readTimeout   = 120 * time.Second

	// pool size matches CTRL_NUM_WORKERS on the C side
	poolSize = 4
)

// cmdConn is a single command connection in the pool.
type cmdConn struct {
	conn net.Conn
	mu   sync.Mutex
}

// Bridge manages the C2 server process and communicates with it
// through a Unix domain socket. It spawns the server as a child
// process in headless mode, waits for the control socket to appear,
// then opens a pool of command connections and one event connection.
// Multiple operators can execute commands in parallel.
type Bridge struct {
	binaryPath  string
	socketPath  string
	ProfilePath string
	cmd         *exec.Cmd
	pool        [poolSize]*cmdConn
	poolIdx     uint64
	poolMu      sync.Mutex
	evtConn     net.Conn
	eventCh     chan models.Event
	connected   bool
	stopCh      chan struct{}
}

// NewBridge creates a bridge that will spawn the given binary and
// connect to the given socket path.
func NewBridge(binaryPath, socketPath string) *Bridge {
	return &Bridge{
		binaryPath:  binaryPath,
		socketPath:  socketPath,
		ProfilePath: "profile.conf",
		eventCh:     make(chan models.Event, 256),
		stopCh:      make(chan struct{}),
	}
}

// Events returns the channel where real-time events are sent.
func (b *Bridge) Events() <-chan models.Event {
	return b.eventCh
}

// Start spawns the C2 server process in headless mode and connects
// to its control socket. The server creates the socket file, then
// we open multiple command connections and one event connection.
func (b *Bridge) Start() error {
	// remove stale socket file if it exists
	os.Remove(b.socketPath)

	// spawn the C2 server in headless mode
	b.cmd = exec.Command(b.binaryPath, "--headless", "--socket", b.socketPath)
	b.cmd.Stdout = os.Stdout
	b.cmd.Stderr = os.Stderr

	if err := b.cmd.Start(); err != nil {
		return fmt.Errorf("cannot start C2 server (%s): %w", b.binaryPath, err)
	}
	log.Printf("[bridge] C2 server started (pid %d)", b.cmd.Process.Pid)

	// watch for early exit in background
	earlyExit := make(chan error, 1)
	go func() {
		earlyExit <- b.cmd.Wait()
	}()

	// wait for the socket file to appear
	for i := 0; i < connectRetry; i++ {
		select {
		case err := <-earlyExit:
			return fmt.Errorf("C2 server exited early: %w", err)
		default:
		}

		if _, err := os.Stat(b.socketPath); err == nil {
			// socket file exists, try to connect
			if err := b.connect(); err == nil {
				return nil
			}
		}

		log.Printf("[bridge] waiting for C2 server socket (%d/%d)...", i+1, connectRetry)
		time.Sleep(retryInterval)
	}

	// ran out of retries, kill the server
	b.cmd.Process.Kill()
	return fmt.Errorf("C2 server did not create socket at %s after %d attempts",
		b.socketPath, connectRetry)
}

// openCmdConn opens a single command-mode connection to the C server.
func (b *Bridge) openCmdConn() (net.Conn, error) {
	conn, err := net.Dial("unix", b.socketPath)
	if err != nil {
		return nil, fmt.Errorf("command connection failed: %w", err)
	}
	if _, err := conn.Write([]byte{modeCMD}); err != nil {
		conn.Close()
		return nil, fmt.Errorf("cannot send command mode byte: %w", err)
	}
	return conn, nil
}

// connect opens the command connection pool and the event connection.
func (b *Bridge) connect() error {
	// open pool of command connections
	for i := 0; i < poolSize; i++ {
		conn, err := b.openCmdConn()
		if err != nil {
			// close any we already opened
			for j := 0; j < i; j++ {
				b.pool[j].conn.Close()
				b.pool[j] = nil
			}
			return err
		}
		b.pool[i] = &cmdConn{conn: conn}
	}

	// open event connection
	evtConn, err := net.Dial("unix", b.socketPath)
	if err != nil {
		for i := 0; i < poolSize; i++ {
			b.pool[i].conn.Close()
			b.pool[i] = nil
		}
		return fmt.Errorf("event connection failed: %w", err)
	}

	if _, err := evtConn.Write([]byte{modeEVENT}); err != nil {
		for i := 0; i < poolSize; i++ {
			b.pool[i].conn.Close()
			b.pool[i] = nil
		}
		evtConn.Close()
		return fmt.Errorf("cannot send event mode byte: %w", err)
	}

	b.evtConn = evtConn
	b.connected = true

	// start reading events in background
	go b.readEvents()

	log.Printf("[bridge] connected to C2 server at %s (%d command connections)", b.socketPath, poolSize)
	return nil
}

// Stop closes all connections and kills the C2 server process.
func (b *Bridge) Stop() {
	close(b.stopCh)
	b.connected = false

	for i := 0; i < poolSize; i++ {
		if b.pool[i] != nil {
			b.pool[i].conn.Close()
		}
	}
	if b.evtConn != nil {
		b.evtConn.Close()
	}

	// send SIGTERM to the C2 server so it cleans up
	if b.cmd != nil && b.cmd.Process != nil {
		log.Printf("[bridge] stopping C2 server (pid %d)...", b.cmd.Process.Pid)
		b.cmd.Process.Signal(os.Interrupt)

		// give it 5 seconds to shut down
		done := make(chan struct{})
		go func() {
			b.cmd.Wait()
			close(done)
		}()

		select {
		case <-done:
			log.Printf("[bridge] C2 server exited cleanly")
		case <-time.After(5 * time.Second):
			log.Printf("[bridge] C2 server did not exit, killing")
			b.cmd.Process.Kill()
		}
	}

	log.Printf("[bridge] disconnected")
}

// IsRunning returns true if the bridge is connected.
func (b *Bridge) IsRunning() bool {
	return b.connected
}

// acquireConn picks the next connection from the pool using
// round-robin and locks it. The caller must release the lock.
func (b *Bridge) acquireConn() *cmdConn {
	b.poolMu.Lock()
	idx := b.poolIdx % uint64(poolSize)
	b.poolIdx++
	b.poolMu.Unlock()

	c := b.pool[idx]
	c.mu.Lock()
	return c
}

// Execute sends a command to the C2 server and returns its output.
// Multiple calls can run in parallel using different connections
// from the pool. Each connection is locked individually so at most
// poolSize commands run concurrently.
func (b *Bridge) Execute(command string) (string, error) {
	if !b.connected {
		return "", fmt.Errorf("not connected to C2 server")
	}

	c := b.acquireConn()
	defer c.mu.Unlock()

	if c.conn == nil {
		return "", fmt.Errorf("connection is nil")
	}

	// send the command as a length-prefixed frame
	if err := sendFrame(c.conn, []byte(command)); err != nil {
		b.connected = false
		return "", fmt.Errorf("cannot send command: %w", err)
	}

	// read the status byte (0 = ok, 1 = error)
	c.conn.SetReadDeadline(time.Now().Add(readTimeout))
	status := make([]byte, 1)
	if _, err := io.ReadFull(c.conn, status); err != nil {
		b.connected = false
		return "", fmt.Errorf("cannot read status: %w", err)
	}

	// read the output frame
	output, err := recvFrame(c.conn)
	if err != nil {
		b.connected = false
		return "", fmt.Errorf("cannot read output: %w", err)
	}

	result := string(output)

	if status[0] != 0 {
		return "", fmt.Errorf("command error: %s", result)
	}

	// check output for events and broadcast them
	b.detectEvents(result)

	return result, nil
}

// ExecuteSession sends a command to a specific client session.
// Uses the C server's "exec <id> <cmd>" command which resolves
// the listener port and level automatically.
func (b *Bridge) ExecuteSession(sessionID, command string) (string, error) {
	return b.Execute(fmt.Sprintf("exec %s %s", sessionID, command))
}

// readEvents reads event frames from the event connection
// and sends them to the event channel.
func (b *Bridge) readEvents() {
	for {
		select {
		case <-b.stopCh:
			return
		default:
		}

		data, err := recvFrame(b.evtConn)
		if err != nil {
			if b.connected {
				log.Printf("[bridge] event connection lost: %v", err)
				b.connected = false
			}
			return
		}

		event := parseEvent(string(data))
		select {
		case b.eventCh <- event:
		default:
			// channel full, drop oldest
		}
	}
}

// detectEvents checks command output for known patterns
// and broadcasts matching events.
func (b *Bridge) detectEvents(output string) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		var ev *models.Event

		switch {
		case strings.Contains(line, "New client connected"):
			ev = &models.Event{
				Type: "new_session",
				Data: map[string]string{"message": line},
				Time: time.Now(),
			}
		case strings.Contains(line, "Listener") && strings.Contains(line, "started"):
			ev = &models.Event{
				Type: "listener_started",
				Data: map[string]string{"message": line},
				Time: time.Now(),
			}
		case strings.Contains(line, "Listener") && strings.Contains(line, "stopped"):
			ev = &models.Event{
				Type: "listener_stopped",
				Data: map[string]string{"message": line},
				Time: time.Now(),
			}
		case strings.Contains(line, "0x0B sent"):
			ev = &models.Event{
				Type: "remote_listener_started",
				Data: map[string]string{"message": line},
				Time: time.Now(),
			}
		case strings.Contains(line, "ACK") && strings.Contains(line, "Listener") && strings.Contains(line, "started"):
			ev = &models.Event{
				Type: "listener_started",
				Data: map[string]string{"message": line},
				Time: time.Now(),
			}
		case strings.Contains(line, "[INFO] Client") && strings.Contains(line, "host="):
			ev = &models.Event{
				Type: "client_info",
				Data: map[string]string{"message": line},
				Time: time.Now(),
			}
		case strings.Contains(line, "Client disconnected"):
			ev = &models.Event{
				Type: "session_lost",
				Data: map[string]string{"message": line},
				Time: time.Now(),
			}
		}

		if ev != nil {
			select {
			case b.eventCh <- *ev:
			default:
			}
		}
	}
}

// parseEvent converts a "type:data" event string to an Event struct.
// For command_output events the C server sends "command_output:session_id:output text"
// so we extract the session and output into separate fields.
func parseEvent(raw string) models.Event {
	parts := strings.SplitN(raw, ":", 2)
	evType := strings.TrimSpace(parts[0])
	evMsg := ""
	if len(parts) > 1 {
		evMsg = strings.TrimSpace(parts[1])
	}

	data := map[string]string{"message": evMsg}

	// for command output, try to extract session id from the payload
	// format: "command_output:SESSION_ID:actual output here"
	if evType == "command_output" || evType == "exec_output" || evType == "output" || evType == "response" || evType == "exec_result" {
		subParts := strings.SplitN(evMsg, ":", 2)
		if len(subParts) == 2 {
			possibleID := strings.TrimSpace(subParts[0])
			outputText := strings.TrimSpace(subParts[1])
			// session ids are hex strings, at least 8 chars
			if len(possibleID) >= 8 && isHexString(possibleID) {
				data["session"] = possibleID
				data["output"] = outputText
			}
		}
	}

	return models.Event{
		Type: evType,
		Data: data,
		Time: time.Now(),
	}
}

func isHexString(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// sendFrame writes a length-prefixed frame to the connection.
func sendFrame(conn net.Conn, data []byte) error {
	length := uint32(len(data))
	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, length)

	if _, err := conn.Write(header); err != nil {
		return err
	}
	if _, err := conn.Write(data); err != nil {
		return err
	}
	return nil
}

// recvFrame reads a length-prefixed frame from the connection.
func recvFrame(conn net.Conn) ([]byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}

	length := binary.BigEndian.Uint32(header)
	if length > maxFrameSize {
		return nil, fmt.Errorf("frame too large: %d bytes", length)
	}

	data := make([]byte, length)
	if _, err := io.ReadFull(conn, data); err != nil {
		return nil, err
	}

	return data, nil
}