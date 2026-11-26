package windowsservice

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/otuschhoff/adbind/pkg/logging"
)

const fixtureLogPath = "private/events.jsonl"

func readFixtureLog(dir string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	body, err := root.ReadFile(fixtureLogPath)
	return body, errors.Join(err, root.Close())
}

func TestInstalledLoggingUsesLifecycleInstanceAndGeneration(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	root := t.TempDir()
	path := filepath.Join(root, fixtureLogPath)
	var instance string
	err := run(ctx, Options{}, func(ctx context.Context) (Engine, error) {
		opts := installedLoggingOptions(ctx, 41)
		if !opts.DisableConsole {
			t.Fatal("SCM console output unexpectedly enabled")
		}
		opts.File = &logging.FileOptions{Path: path}
		logger, err := logging.NewLoggerWithOptions(opts)
		if err != nil {
			return nil, err
		}
		if err := logger.Emit(logging.Event{ID: logging.EventLegacy, Severity: logging.SevInfo, Component: "fixture", Message: "identity qualification"}); err != nil {
			return nil, err
		}
		return &testEngine{done: make(chan error), close: logger.CloseContext}, nil
	}, func(owner *runtimeOwner) (io.Closer, error) {
		instance = owner.instance
		return &testResource{}, nil
	}, func(phase string) {
		if phase == "running" {
			cancel()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := readFixtureLog(root)
	if err != nil {
		t.Fatal(err)
	}
	var event logging.Event
	if err := json.Unmarshal(body, &event); err != nil || event.Instance != instance || event.Generation != 41 || instance == "" {
		t.Fatal("installed diagnostics lost lifecycle identity or generation", err)
	}
}
