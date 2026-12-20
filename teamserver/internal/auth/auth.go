package auth

import (
	"fmt"
	"time"

	"dragon/teamserver/internal/models"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

// Manager handles operator authentication and JWT tokens.
type Manager struct {
	secret     []byte
	tokenHours int
	operators  map[string]*operatorRecord
}

type operatorRecord struct {
	hash []byte
	role string
}

// NewManager creates an auth manager with the given operators.
// It hashes each operator password with bcrypt on startup.
func NewManager(secret string, tokenHours int, operators []models.Operator) (*Manager, error) {
	m := &Manager{
		secret:     []byte(secret),
		tokenHours: tokenHours,
		operators:  make(map[string]*operatorRecord),
	}

	for _, op := range operators {
		hash, err := bcrypt.GenerateFromPassword([]byte(op.Password), bcrypt.DefaultCost)
		if err != nil {
			return nil, fmt.Errorf("cannot hash password for %s: %w", op.Username, err)
		}
		m.operators[op.Username] = &operatorRecord{
			hash: hash,
			role: op.Role,
		}
	}

	return m, nil
}

// Authenticate checks the username and password. Returns a JWT on success.
func (m *Manager) Authenticate(username, password string) (string, string, error) {
	rec, ok := m.operators[username]
	if !ok {
		return "", "", fmt.Errorf("invalid credentials")
	}

	if err := bcrypt.CompareHashAndPassword(rec.hash, []byte(password)); err != nil {
		return "", "", fmt.Errorf("invalid credentials")
	}

	token, err := m.generateToken(username, rec.role)
	if err != nil {
		return "", "", fmt.Errorf("cannot create token: %w", err)
	}

	return token, rec.role, nil
}

// ValidateToken checks if a JWT is valid and returns the claims.
func (m *Manager) ValidateToken(tokenStr string) (string, string, error) {
	token, err := jwt.Parse(tokenStr, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return m.secret, nil
	})

	if err != nil || !token.Valid {
		return "", "", fmt.Errorf("invalid token")
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return "", "", fmt.Errorf("invalid claims")
	}

	username, _ := claims["sub"].(string)
	role, _ := claims["role"].(string)

	if username == "" {
		return "", "", fmt.Errorf("missing username in token")
	}

	return username, role, nil
}

// generateToken creates a signed JWT for the given operator.
func (m *Manager) generateToken(username, role string) (string, error) {
	claims := jwt.MapClaims{
		"sub":  username,
		"role": role,
		"iat":  time.Now().Unix(),
		"exp":  time.Now().Add(time.Duration(m.tokenHours) * time.Hour).Unix(),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(m.secret)
}