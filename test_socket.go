//go:build ignore
// +build ignore

package main

import (
	"log"
	"os"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/server"
)

// mockHandler implements server.RequestHandler for testing
type mockHandler struct{}

func (m *mockHandler) HandleRequest(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	log.Printf("Mock handler: cmd=%d", req.Cmd)

	// Handle command 0 (ping) and command 32 (interface version query)
	if req.Cmd == 0 {
		// WINBINDD_NULL / ping - return protocol version
		log.Printf("Handling ping, returning version 33")
		resp := &protocol.WinbinddResponse{
			Length:        20,
			StructVersion: 2,
			Result:        33, // Protocol version
			ExtraLen:      0,
		}
		return resp, nil
	} else if req.Cmd == 32 {
		// WINBINDD_INTERFACE_VERSION_QUERY - return version string
		log.Printf("Handling interface version query")
		versionStr := "33"
		resp := &protocol.WinbinddResponse{
			Length:        20,
			StructVersion: 2,
			Result:        0,
			ExtraLen:      uint32(len(versionStr)),
		}
		copy(resp.Data[:], versionStr)
		return resp, nil
	}

	// Default response for other commands
	log.Printf("Unknown command %d, returning default", req.Cmd)
	resp := &protocol.WinbinddResponse{
		Length:        20,
		StructVersion: 2,
		Result:        0,
		ExtraLen:      0,
	}
	return resp, nil
}

func main() {
	os.Exit(run())
}

func run() int {
	logger := logging.NewStartupLogger(false)
	defer logger.DrainStartup()
	log.Println("Testing socket creation...")

	// Create a minimal server
	srv, err := server.NewServer(
		logger,
		"/var/run/samba/winbindd/pipe",
		&mockHandler{},
	)
	if err != nil {
		log.Printf("Failed to create server: %v", err)
		return 1
	}

	srv.SetDebugSocketSetup(true)
	srv.SetDebugSocketRequests(true)

	// Start server (blocks)
	log.Println("Starting server...")
	if err := srv.Start(); err != nil {
		log.Printf("Server failed: %v", err)
		return 1
	}
	return 0
}
