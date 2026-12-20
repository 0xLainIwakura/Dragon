package api

import (
	"dragon/teamserver/internal/auth"
	"dragon/teamserver/internal/bridge"
	"dragon/teamserver/internal/hub"
	"dragon/teamserver/internal/store"
	"github.com/gin-gonic/gin"
)

// NewRouter sets up all API routes and returns the gin engine.
// allowedIPs can be empty to allow all, or a list of IPs to restrict access.
func NewRouter(am *auth.Manager, br *bridge.Bridge, st *store.Store, h *hub.Hub, allowedIPs []string) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery(), IPWhitelistMiddleware(allowedIPs), CORSMiddleware())

	handlers := &Handlers{
		Auth:   am,
		Bridge: br,
		Store:  st,
		Hub:    h,
	}

	api := r.Group("/api")
	{
		// Public routes
		api.POST("/auth/login", handlers.Login)

		// WebSocket (token in query string)
		api.GET("/ws", WebSocketHandler(am, h))

		// Protected routes
		protected := api.Group("")
		protected.Use(AuthMiddleware(am))
		{
			// Status
			protected.GET("/status", handlers.GetStatus)

			// Raw command to the C2 server
			protected.POST("/command", handlers.RawCommand)

			// Sessions
			protected.GET("/sessions", handlers.GetSessions)
			protected.GET("/sessions/:id", handlers.GetSession)
			protected.DELETE("/sessions/:id", handlers.RemoveSession)
			protected.POST("/sessions/:id/disconnect", handlers.DisconnectSession)
			protected.POST("/sessions/:id/command", handlers.SessionCommand)
			protected.POST("/sessions/:id/listener", handlers.StartRemoteListener)
			protected.DELETE("/sessions/:id/listener/:name", handlers.StopRemoteListener)
			protected.POST("/sessions/:id/execmem", handlers.ExecMemory)

			// Listeners
			protected.GET("/listeners", handlers.ListListeners)
			protected.POST("/listeners", handlers.StartListener)
			protected.DELETE("/listeners/:name", handlers.StopListener)

			// Payload generation
			protected.POST("/generate", handlers.GeneratePayload)

			// Generated output files (download)
			protected.GET("/output", handlers.ListOutputFiles)
			protected.GET("/output/:filename", handlers.DownloadOutputFile)

			// Malleable profile
			protected.GET("/profile", handlers.GetProfile)
			protected.PUT("/profile", handlers.SaveProfile)
			protected.POST("/profile/reload", handlers.ReloadProfile)
			protected.GET("/profile/current", handlers.GetCurrentProfile)
		}
	}

	return r
}