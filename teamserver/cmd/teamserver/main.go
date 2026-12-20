package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"dragon/teamserver/internal/api"
	"dragon/teamserver/internal/auth"
	"dragon/teamserver/internal/bridge"
	"dragon/teamserver/internal/config"
	"dragon/teamserver/internal/hub"
	"dragon/teamserver/internal/store"
)

func main() {
	configPath := flag.String("config", "configs/teamserver.yaml", "path to config file")
	flag.Parse()

	// Load config
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("[main] %v", err)
	}
	log.Printf("[main] config loaded from %s", *configPath)

	// Set up auth manager
	am, err := auth.NewManager(cfg.Auth.Secret, cfg.Auth.TokenHours, cfg.Operators)
	if err != nil {
		log.Fatalf("[main] %v", err)
	}
	log.Printf("[main] auth ready (%d operators)", len(cfg.Operators))

	// Connect to MongoDB (optional, does not fail on error)
	st := store.NewStore(cfg.MongoDB.URI, cfg.MongoDB.Database, cfg.MongoDB.Collection)
	defer st.Close()

	// Create WebSocket hub
	h := hub.NewHub()
	go h.Run()

	// Spawn the C2 server and connect to its control socket
	br := bridge.NewBridge(cfg.C2.Binary, cfg.C2.Socket)
	if err := br.Start(); err != nil {
		log.Fatalf("[main] %v", err)
	}

	// Forward bridge events to WebSocket hub
	go func() {
		for event := range br.Events() {
			h.Broadcast(event)
		}
	}()

	// Set up HTTP router
	router := api.NewRouter(am, br, st, h, nil)

	// Start HTTP server in a goroutine
	addr := cfg.Addr()
	go func() {
		log.Printf("[main] team server listening on %s", addr)
		if err := router.Run(addr); err != nil {
			log.Fatalf("[main] HTTP server error: %v", err)
		}
	}()

	// Print banner
	fmt.Println()
	fmt.Println("  ____                              ")
	fmt.Println(" |  _ \\ _ __ __ _  __ _  ___  _ __  ")
	fmt.Println(" | | | | '__/ _` |/ _` |/ _ \\| '_ \\ ")
	fmt.Println(" | |_| | | | (_| | (_| | (_) | | | |")
	fmt.Println(" |____/|_|  \\__,_|\\__, |\\___/|_| |_|")
	fmt.Println("                  |___/              ")
	fmt.Println()
	fmt.Printf(" Team Server v1.0\n")
	fmt.Printf(" Listening on %s\n", addr)
	fmt.Printf(" C2 binary: %s\n", cfg.C2.Binary)
	fmt.Printf(" C2 socket: %s\n", cfg.C2.Socket)
	fmt.Printf(" Operators: %d\n", len(cfg.Operators))
	fmt.Printf(" MongoDB: %v\n", st.IsConnected())
	fmt.Println()

	// Wait for shutdown signal
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Printf("[main] shutting down...")
	br.Stop()
	log.Printf("[main] done")
}