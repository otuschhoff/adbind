//go:build !windows

package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"time"
)

type socketOperations struct {
	euid     func() int
	uid      func() int
	stat     func(string) (os.FileInfo, error)
	mkdirAll func(string, os.FileMode) error
	chmod    func(string, os.FileMode) error
	chown    func(string, int, int) error
	remove   func(string) error
	listen   func(string, string) (net.Listener, error)
	command  func(context.Context, ...string) ([]byte, error)
}

func defaultSocketOperations() *socketOperations {
	return &socketOperations{
		euid: os.Geteuid, uid: os.Getuid, stat: os.Stat, mkdirAll: os.MkdirAll,
		chmod: os.Chmod, chown: os.Chown, remove: os.Remove, listen: net.Listen,
		command: runSocketCommand,
	}
}

type socketCommandOutput struct{ body []byte }

func (output *socketCommandOutput) Write(body []byte) (int, error) {
	const maximumOutput = 8 << 10
	remaining := maximumOutput - len(output.body)
	if remaining > len(body) {
		remaining = len(body)
	}
	output.body = append(output.body, body[:remaining]...)
	return len(body), nil
}

func runSocketCommand(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "sudo", append([]string{"-n"}, args...)...)
	cmd.WaitDelay = time.Second
	output := &socketCommandOutput{}
	cmd.Stdout, cmd.Stderr = output, output
	err := cmd.Run()
	return output.body, errors.Join(err, ctx.Err())
}

func (s *Server) socketCommand(ctx context.Context, operation string, args ...string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("check context before socket setup command: %w", err)
	}
	output, err := s.ops.command(ctx, append([]string{operation}, args...)...)
	err = errors.Join(err, ctx.Err())
	if err != nil {
		return fmt.Errorf("socket setup sudo %s: %w: %s", operation, err, output)
	}
	return nil
}

func (s *Server) restoreSocketDirectory(ctx context.Context) error {
	if s.restoreDir == "" {
		return nil
	}
	if err := s.socketCommand(ctx, "chown", "0:0", s.restoreDir); err != nil {
		return fmt.Errorf("restore socket directory ownership: %w", err)
	}
	s.restoreDir = ""
	return nil
}
