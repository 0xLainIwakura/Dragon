package config

import (
	"fmt"
	"os"

	"dragon/teamserver/internal/models"
	"gopkg.in/yaml.v3"
)

// Config holds all team server settings loaded from YAML.
type Config struct {
	Server  ServerConfig  `yaml:"server"`
	C2      C2Config      `yaml:"c2"`
	MongoDB MongoConfig   `yaml:"mongodb"`
	Auth    AuthConfig    `yaml:"auth"`
	Operators []models.Operator `yaml:"operators"`
}

// ServerConfig has the team server listen address.
type ServerConfig struct {
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
}

// C2Config has the C2 server binary path and control socket path.
type C2Config struct {
	Binary string `yaml:"binary"`
	Socket string `yaml:"socket"`
}

// MongoConfig has MongoDB connection details.
type MongoConfig struct {
	URI        string `yaml:"uri"`
	Database   string `yaml:"database"`
	Collection string `yaml:"collection"`
}

// AuthConfig has JWT signing settings.
type AuthConfig struct {
	Secret     string `yaml:"secret"`
	TokenHours int    `yaml:"token_hours"`
}

// Load reads the YAML config file and returns a Config struct.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read config file: %w", err)
	}

	cfg := &Config{
		Server: ServerConfig{
			Host: "0.0.0.0",
			Port: 40056,
		},
		MongoDB: MongoConfig{
			URI:        "mongodb://localhost:27017",
			Database:   "dragon",
			Collection: "sessions",
		},
		Auth: AuthConfig{
			Secret:     "change-this-secret-key",
			TokenHours: 24,
		},
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("cannot parse config file: %w", err)
	}

	if cfg.C2.Binary == "" {
		cfg.C2.Binary = "./server"
	}
	if cfg.C2.Socket == "" {
		cfg.C2.Socket = "/tmp/dragon.sock"
	}

	if len(cfg.Operators) == 0 {
		return nil, fmt.Errorf("at least one operator is required in config")
	}

	return cfg, nil
}

// Addr returns the listen address as host:port.
func (c *Config) Addr() string {
	return fmt.Sprintf("%s:%d", c.Server.Host, c.Server.Port)
}