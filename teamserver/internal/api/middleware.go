package api

import (
	"net"
	"net/http"
	"strings"

	"dragon/teamserver/internal/auth"
	"github.com/gin-gonic/gin"
)

// AuthMiddleware checks the Authorization header for a valid JWT.
// On success it sets "username" and "role" in the gin context.
func AuthMiddleware(am *auth.Manager) gin.HandlerFunc {
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		if header == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"success": false,
				"error":   "missing authorization header",
			})
			return
		}

		// Expect "Bearer <token>"
		parts := strings.SplitN(header, " ", 2)
		if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"success": false,
				"error":   "invalid authorization format",
			})
			return
		}

		username, role, err := am.ValidateToken(parts[1])
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"success": false,
				"error":   "invalid or expired token",
			})
			return
		}

		c.Set("username", username)
		c.Set("role", role)
		c.Next()
	}
}

// AdminOnly restricts a route to operators with the "admin" role.
func AdminOnly() gin.HandlerFunc {
	return func(c *gin.Context) {
		role, _ := c.Get("role")
		if role != "admin" {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"success": false,
				"error":   "admin access required",
			})
			return
		}
		c.Next()
	}
}

// CORSMiddleware allows cross-origin requests from the GUI.
func CORSMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Access-Control-Allow-Origin", "*")
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type")
		c.Header("Access-Control-Max-Age", "86400")

		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}

		c.Next()
	}
}

func IPWhitelistMiddleware(allowed []string) gin.HandlerFunc {
	allowMap := make(map[string]bool, len(allowed))
	for _, ip := range allowed {
		host := strings.TrimSpace(ip)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		allowMap[host] = true
	}

	return func(c *gin.Context) {
		if len(allowMap) == 0 {
			c.Next()
			return
		}

		clientIP := c.ClientIP()
		host := clientIP
		if h, _, err := net.SplitHostPort(clientIP); err == nil {
			host = h
		}

		if !allowMap[host] {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"success": false,
				"error":   "access denied",
			})
			return
		}

		c.Next()
	}
}