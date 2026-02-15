// Test server for wbinfo compatibility
package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/handlers"
	"github.com/otuschhoff/adbind/pkg/server"
)

func main() {
	socketPath := "/var/run/samba/winbindd/pipe"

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
	handler := handlers.NewHandler(nil, "TEST", "test.local", 33, cfg)

	// Create server
	srv, err := server.NewServer(socketPath, handler)
	if err != nil {
		log.Fatalf("Failed to create server: %v", err)
	}

	// Enable debug logging
	srv.SetDebugSocketSetup(true)
	srv.SetDebugSocketRequests(true)

	log.Printf("Test server listening on: %s", socketPath)
	log.Printf("Run: wbinfo -p")

	// Start server
	go func() {
		if err := srv.Start(); err != nil {
			log.Fatalf("Server error: %v", err)
		}
	}()

	// Wait for interrupt
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	log.Println("Shutting down...")
	srv.Stop()
	os.Remove(socketPath)
}
