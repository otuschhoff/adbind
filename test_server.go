//go:build ignore
// +build ignore

// Test server for protocol validation without AD
package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/handlers"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/server"
)

func main() {
	os.Exit(run())
}

func run() int {
	logger := logging.NewStartupLogger(false)
	defer logger.DrainStartup()
	socketPath := "/tmp/test_winbind.sock"

	// Remove old socket
	os.Remove(socketPath)

	// Create a handler with nil AD client (for protocol testing only)
	cfg := &config.Config{
		ProtocolVersion: 33,
		Domain: config.DomainConfig{
			DNSDomain:             "test.local",
			TrustDomainRescanMins: 60,
			DCRescanMins:          60,
			SiteRescanMins:        12 * 60,
		},
	}
	handler := handlers.NewHandler(logger, nil, "TEST", "test.local", 33, cfg)

	// Create server
	srv, err := server.NewServer(logger, socketPath, handler)
	if err != nil {
		log.Printf("Failed to create server: %v", err)
		return 1
	}

	log.Printf("Test server listening on: %s", socketPath)
	log.Printf("Run: python3 test_ping.py")

	// Start server
	done := make(chan error, 1)
	go func() { done <- srv.Start() }()

	// Wait for interrupt
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigChan)
	select {
	case <-sigChan:
	case err := <-done:
		if err != nil {
			log.Printf("Server error: %v", err)
			return 1
		}
		<-sigChan
	}

	log.Println("Shutting down...")
	if err := srv.Stop(); err != nil {
		log.Printf("Stop server: %v", err)
		return 1
	}
	os.Remove(socketPath)
	return 0
}
