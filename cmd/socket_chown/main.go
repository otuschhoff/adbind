package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: adbind-socket-chown <socket-path>")
		os.Exit(2)
	}

	socketPath := os.Args[1]
	parentDir := filepath.Dir(socketPath)
	info, err := os.Stat(parentDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "stat parent dir failed: %v\n", err)
		os.Exit(1)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		fmt.Fprintln(os.Stderr, "stat parent dir failed: unexpected stat type")
		os.Exit(1)
	}
	if err := os.Chown(parentDir, 0, int(stat.Gid)); err != nil {
		fmt.Fprintf(os.Stderr, "chown parent dir failed: %v\n", err)
		os.Exit(1)
	}
	if err := os.Chmod(parentDir, 0775); err != nil {
		fmt.Fprintf(os.Stderr, "chmod parent dir failed: %v\n", err)
		os.Exit(1)
	}
	if err := os.Chown(socketPath, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "chown failed: %v\n", err)
		os.Exit(1)
	}
	if err := os.Chmod(socketPath, 0777); err != nil {
		fmt.Fprintf(os.Stderr, "chmod failed: %v\n", err)
		os.Exit(1)
	}
}
