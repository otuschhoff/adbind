package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: adbind-socket-chown <socket-path>")
		os.Exit(2)
	}

	socketPath := os.Args[1]
	parentDir := filepath.Dir(socketPath)
	if err := os.Chown(parentDir, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "chown parent dir failed: %v\n", err)
		os.Exit(1)
	}
	if err := os.Chmod(parentDir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "chmod parent dir failed: %v\n", err)
		os.Exit(1)
	}
	if err := os.Chown(socketPath, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "chown failed: %v\n", err)
		os.Exit(1)
	}
	if err := os.Chmod(socketPath, 0666); err != nil {
		fmt.Fprintf(os.Stderr, "chmod failed: %v\n", err)
		os.Exit(1)
	}
}
