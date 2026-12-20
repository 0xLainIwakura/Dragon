package api

import (
	"log"
	"net/http"

	"dragon/teamserver/internal/auth"
	"dragon/teamserver/internal/hub"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	// Allow all origins for now. The GUI will connect from localhost
	// or a different host. Tighten this in production.
	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

// WebSocketHandler upgrades the HTTP connection to a WebSocket.
// The token is passed as a query parameter: /api/ws?token=xxx
// GET /api/ws
func WebSocketHandler(am *auth.Manager, h *hub.Hub) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Validate token from query string
		token := c.Query("token")
		if token == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "token required"})
			return
		}

		username, _, err := am.ValidateToken(token)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid token"})
			return
		}

		// Upgrade to WebSocket
		conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
		if err != nil {
			log.Printf("[ws] upgrade failed: %v", err)
			return
		}

		// Register client in the hub
		client := h.Register(conn, username)

		// Read pump: just listen for close messages
		go func() {
			defer h.Unregister(client)
			for {
				_, _, err := conn.ReadMessage()
				if err != nil {
					return
				}
			}
		}()
	}
}