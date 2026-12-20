import { createContext, useContext, useState, useEffect, useRef, ReactNode, useCallback } from "react";
import { useAuth } from "./AuthContext";
import { DragonWebSocket, WSEvent } from "../api/websocket";
import * as api from "../api/client";

export interface Session {
  id: string;
  level: number;
  father: string;
  transport: string;
  ip: string;
  port: string;
  listenerPort: string;
  status: string;
  lastBeacon: string;
  isAdmin: boolean;
  hostname: string;
  os: string;
}

export interface Listener {
  name: string;
  proto: string;
  port: string;
  status: string;
  owner: string;
  ownerClientId: string;  /* hex hash ID of the owning client, empty for server listeners */
}

export interface TermLine {
  time: string;
  type: "input" | "output" | "info" | "error";
  text: string;
}

interface AppState {
  sessions: Session[];
  listeners: Listener[];
  events: WSEvent[];
  activeSession: string | null;
  termHistory: Record<string, TermLine[]>;
  globalLog: TermLine[];
  setActiveSession: (id: string | null) => void;
  refreshSessions: () => void;
  refreshListeners: () => void;
  sendCommand: (sessionId: string, command: string) => Promise<void>;
  sendRaw: (command: string) => Promise<string>;
  addTermLine: (sessionId: string, line: TermLine) => void;
  addGlobalLog: (line: TermLine) => void;
}

const AppContext = createContext<AppState>(null!);

function parseClients(raw: string): Session[] {
  if (!raw || raw.trim() === "" || raw.includes("No clients")) return [];
  const sessions: Session[] = [];
  const blocks = raw.split("---");

  for (const block of blocks) {
    const id = block.match(/ID:\s*(\S+)/)?.[1];
    if (!id || id === "N/A") continue;

    const privField = block.match(/Privilege:\s*(\S+)/)?.[1] || block.match(/Admin:\s*(\S+)/)?.[1] || "";
    const privLower = privField.toLowerCase();
    const isAdmin = privLower === "admin" || privLower === "administrator" || privLower.includes("admin") || privLower === "elevated" || privLower === "high" || privLower === "yes" || privLower === "true" || privField === "1";

    sessions.push({
      id,
      level: parseInt(block.match(/Level:\s*(\d+)/)?.[1] || "1"),
      father: block.match(/Father:\s*(\S+)/)?.[1] || "",
      transport: block.match(/Transport:\s*(\S+)/)?.[1] || "",
      ip: block.match(/IP:\s*(\S+)/)?.[1] || "",
      port: block.match(/Port:\s*(\S+)/)?.[1] || "",
      listenerPort: block.match(/ListenerPort:\s*(\d+)/)?.[1] || "",
      status: block.match(/Status:\s*(\S+)/)?.[1] || "active",
      lastBeacon: block.match(/Last Beacon:\s*(\d+)/)?.[1]?.trim() || "",
      isAdmin,
      hostname: block.match(/Hostname:\s*(.+)/)?.[1]?.trim() || "",
      os: block.match(/OS:\s*(.+)/)?.[1]?.trim() || "",
    });
  }

  return sessions;
}

function parseListeners(raw: string): Listener[] {
  if (!raw || raw.trim() === "" || raw.includes("(none)")) return [];
  const listeners: Listener[] = [];
  const lines = raw.split("\n");

  for (const line of lines) {
    // match registry_list_all format:
    //   "name" [transport] port N (server)
    //   "name" [transport] port N (client <hex_id>)
    //   "name" [transport] port N (client <slot_int>)   (legacy)
    const match = line.match(/"([^"]+)"\s+\[([^\]]+)\]\s+port\s+(\d+)\s*\(([^)]*)\)/);
    if (match) {
      const ownerRaw = match[4]?.trim() || "server";
      // extract client hex ID if present (40-char hex after "client ")
      let ownerClientId = "";
      const cidMatch = ownerRaw.match(/^client\s+([0-9a-fA-F]{40})$/);
      if (cidMatch) {
        ownerClientId = cidMatch[1];
      }
      listeners.push({
        name: match[1],
        proto: match[2],
        port: match[3],
        status: "active",
        owner: ownerRaw,
        ownerClientId,
      });
    }
  }

  return listeners;
}

function timestamp(): string {
  return new Date().toLocaleTimeString("en-GB", { hour12: false });
}

export function AppProvider({ children }: { children: ReactNode }) {
  const { token, serverUrl } = useAuth();
  const [sessions, setSessions] = useState<Session[]>([]);
  const [listeners, setListeners] = useState<Listener[]>([]);
  const [events, setEvents] = useState<WSEvent[]>([]);
  const [activeSession, setActiveSession] = useState<string | null>(null);
  const [termHistory, setTermHistory] = useState<Record<string, TermLine[]>>({});
  const [globalLog, setGlobalLog] = useState<TermLine[]>([]);
  const wsRef = useRef<DragonWebSocket | null>(null);
  // track recent outputs per session for dedup (avoids stale closure bug)
  // stores text+timestamp pairs so identical output from repeated commands is not dropped
  const recentOutputs = useRef<Record<string, {text: string, ts: number}[]>>({});

  const addLine = useCallback((sessionId: string, line: TermLine) => {
    setTermHistory((prev) => ({
      ...prev,
      [sessionId]: [...(prev[sessionId] || []), line],
    }));
  }, []);

  // add output line with dedup using ref (not stale state)
  // only dedup if same text arrived within 2 seconds (HTTP + WS double delivery)
  const addOutputLine = useCallback((sessionId: string, text: string) => {
    if (!text) return;
    const now = Date.now();
    const recent = recentOutputs.current[sessionId] || [];
    // purge entries older than 2 seconds
    const fresh = recent.filter(e => now - e.ts < 2000);
    if (fresh.some(e => e.text === text)) return;
    // keep last 5 for dedup window
    recentOutputs.current[sessionId] = [...fresh.slice(-4), {text, ts: now}];
    addLine(sessionId, { time: timestamp(), type: "output", text });
  }, [addLine]);

  const addGlobalLog = useCallback((line: TermLine) => {
    setGlobalLog((prev) => [...prev.slice(-200), line]);
  }, []);

  const sessionsRef = useRef<Session[]>([]);
  sessionsRef.current = sessions;

  const refreshSessions = useCallback(async () => {
    try {
      const res = await api.rawCommand("clients");
      if (res.success && res.data) {
        const parsed = parseClients(res.data.output);
        setSessions(parsed);
      }
    } catch {}
  }, []);

  const refreshListeners = useCallback(async () => {
    try {
      const res = await api.getListeners();
      if (res.success && res.data) {
        const parsed = parseListeners(res.data.output);
        setListeners(parsed);
      }
    } catch {}
  }, []);

  useEffect(() => {
    if (!token || !serverUrl) return;

    const ws = new DragonWebSocket(serverUrl, token);
    wsRef.current = ws;

    ws.onEvent((event) => {
      setEvents((prev) => [...prev.slice(-500), event]);

      if (event.type === "new_session") {
        // show a connecting placeholder before the full refresh
        const msg = event.data?.message || "";
        const idMatch = msg.match(/([a-f0-9]{8,})/i);
        if (idMatch) {
          const newId = idMatch[1];
          setSessions((prev) => {
            if (prev.find((s) => s.id === newId)) return prev;
            return [...prev, {
              id: newId,
              level: 1,
              father: "",
              transport: "",
              ip: "",
              port: "",
              listenerPort: "",
              status: "connecting",
              lastBeacon: "",
              isAdmin: false,
              hostname: "",
              os: "",
            }];
          });
        }
        // full refresh after a short delay so the C server has time to populate
        setTimeout(() => refreshSessions(), 1500);
      }

      if (event.type === "session_lost" || event.type === "session_removed") {
        refreshSessions();
      }

      if (event.type === "client_info") {
        refreshSessions();
      }

      if (event.type === "listener_started" || event.type === "listener_stopped"
          || event.type === "listener_ack") {
        refreshListeners();
      }
      if (event.type === "remote_listener_started" || event.type === "remote_listener_stopped") {
        /* remote listener: ACK may not have arrived yet, delay refresh */
        setTimeout(() => refreshListeners(), 2000);
      }

      // handle command output from multiple sources:
      // 1) HTTP handler broadcast: {session: "id", command: "cmd", output: "text"}
      // 2) bridge event connection: {message: "session_id:output text"} or {message: "output text"}
      if (event.type === "command_output") {
        if (event.data.session && event.data.output) {
          // format 1: structured event from HTTP handler broadcast
          addOutputLine(event.data.session, event.data.output.trim());
        } else if (event.data.message) {
          // format 2: event from C server via bridge event connection
          // the message might be "session_id:output" or just "output"
          const msg = event.data.message.trim();
          // try to extract session id (first field before colon if it looks like a hex id)
          const colonIdx = msg.indexOf(":");
          if (colonIdx > 6) {
            const possibleId = msg.substring(0, colonIdx).trim();
            const outputText = msg.substring(colonIdx + 1).trim();
            // check if this looks like a session id (hex chars)
            if (/^[a-f0-9]+$/i.test(possibleId) && outputText) {
              // find session that starts with this id
              const match = sessionsRef.current.find(
                (s) => s.id === possibleId || s.id.startsWith(possibleId)
              );
              if (match) {
                addOutputLine(match.id, outputText);
              } else {
                // unknown session, try to show it anyway
                addOutputLine(possibleId, outputText);
              }
            } else {
              // not a session:output format, attribute to active session if any
              const active = sessionsRef.current.length > 0
                ? sessionsRef.current[0].id
                : null;
              if (active) addOutputLine(active, msg);
            }
          } else {
            // no colon or too short prefix, try active session
            const active = sessionsRef.current.length > 0
              ? sessionsRef.current[0].id
              : null;
            if (active) addOutputLine(active, msg);
          }
        }
      }

      // also catch other event types that might carry command results
      // the C server might use "exec_output", "output", "response" etc.
      if (
        (event.type === "exec_output" ||
         event.type === "output" ||
         event.type === "response" ||
         event.type === "exec_result") &&
        event.data.message
      ) {
        const msg = event.data.message.trim();
        const colonIdx = msg.indexOf(":");
        if (colonIdx > 6) {
          const possibleId = msg.substring(0, colonIdx).trim();
          const outputText = msg.substring(colonIdx + 1).trim();
          if (/^[a-f0-9]+$/i.test(possibleId) && outputText) {
            const match = sessionsRef.current.find(
              (s) => s.id === possibleId || s.id.startsWith(possibleId)
            );
            if (match) {
              addOutputLine(match.id, outputText);
            } else {
              addOutputLine(possibleId, outputText);
            }
          }
        }
      }

      addGlobalLog({
        time: timestamp(),
        type: "info",
        text: `[${event.type}] ${JSON.stringify(event.data)}`,
      });
    });

    ws.connect();
    refreshSessions();
    refreshListeners();

    const poll = setInterval(() => {
      refreshSessions();
      refreshListeners();
    }, 15000);

    return () => {
      ws.disconnect();
      clearInterval(poll);
    };
  }, [token, serverUrl, refreshSessions, refreshListeners, addLine, addOutputLine, addGlobalLog]);

  async function sendCommand(sessionId: string, command: string) {
    addLine(sessionId, {
      time: timestamp(),
      type: "input",
      text: command,
    });

    try {
      const res = await api.sessionCommand(sessionId, command);
      if (res.success && res.data) {
        const out = res.data.output?.trim();
        if (out) {
          // show HTTP response (usually "[COMMAND] Sent to..." confirmation)
          // use addOutputLine for dedup with incoming WebSocket events
          addOutputLine(sessionId, out);
        }
      } else {
        addLine(sessionId, {
          time: timestamp(),
          type: "error",
          text: res.error || "command failed",
        });
      }
    } catch (err) {
      addLine(sessionId, {
        time: timestamp(),
        type: "error",
        text: "connection error",
      });
    }
  }

  async function sendRaw(command: string): Promise<string> {
    try {
      const res = await api.rawCommand(command);
      if (res.success && res.data) return res.data.output;
      return res.error || "failed";
    } catch {
      return "connection error";
    }
  }

  return (
    <AppContext.Provider
      value={{
        sessions,
        listeners,
        events,
        activeSession,
        termHistory,
        globalLog,
        setActiveSession,
        refreshSessions,
        refreshListeners,
        sendCommand,
        sendRaw,
        addTermLine: addLine,
        addGlobalLog,
      }}
    >
      {children}
    </AppContext.Provider>
  );
}

export function useApp() {
  return useContext(AppContext);
}