package models

import "time"

// Operator is a team server user who can control the C2.
type Operator struct {
	Username string `json:"username" yaml:"username"`
	Password string `json:"-" yaml:"password"`
	Role     string `json:"role" yaml:"role"` // "admin" or "operator"
}

// Session is a connected C2 client tracked in MongoDB.
type Session struct {
	ID          string    `json:"id" bson:"_id"`
	RemoteAddr  string    `json:"remote_addr" bson:"remote_addr"`
	Hostname    string    `json:"hostname" bson:"hostname"`
	Username    string    `json:"username" bson:"username"`
	OS          string    `json:"os" bson:"os"`
	Listener    string    `json:"listener" bson:"listener"`
	ConnectedAt time.Time `json:"connected_at" bson:"connected_at"`
	LastSeen    time.Time `json:"last_seen" bson:"last_seen"`
}

// Listener is a running C2 listener on the server.
type Listener struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Active   bool   `json:"active"`
}

// CommandRequest is the JSON body for executing a command.
type CommandRequest struct {
	Command string `json:"command" binding:"required"`
}

// CommandResponse is the JSON response after executing a command.
type CommandResponse struct {
	Output string `json:"output"`
	Error  string `json:"error,omitempty"`
}

// LoginRequest is the JSON body for authentication.
type LoginRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

// LoginResponse contains the JWT token after successful login.
type LoginResponse struct {
	Token    string `json:"token"`
	Username string `json:"username"`
	Role     string `json:"role"`
}

// Event is a real-time message sent to WebSocket clients.
type Event struct {
	Type string      `json:"type"`
	Data interface{} `json:"data"`
	Time time.Time   `json:"time"`
}

// APIResponse is a generic JSON response wrapper.
type APIResponse struct {
	Success bool        `json:"success"`
	Data    interface{} `json:"data,omitempty"`
	Error   string      `json:"error,omitempty"`
}