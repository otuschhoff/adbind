package adbind

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/adbind/pkg/logging"
)

func TestSDKObserveHooksNilLogger(t *testing.T) {
	hooks := sdkObserveHooks(nil)
	if hooks.Logger != nil {
		t.Fatal("sdkObserveHooks(nil) returned non-nil Logger")
	}
}

func TestSDKADOptionsPropagatesComponentTaggedLoggerWithoutDuplicateExchanges(t *testing.T) {
	// Let NewLoggerWithOptions create the private log directory itself so
	// Windows applies a protected DACL instead of inheriting %TEMP% ACLs.
	logPath := filepath.Join(t.TempDir(), "logs", "adbind-sdk.log")
	logger, err := logging.NewLoggerWithOptions(logging.Options{
		Debug:          true,
		DisableConsole: true,
		File: &logging.FileOptions{
			Path:     logPath,
			MaxBytes: 1 << 20,
		},
	})
	if err != nil {
		t.Fatalf("NewLoggerWithOptions failed: %v", err)
	}

	options := sdkADOptions(logger, adclient.ADOptions{
		DNS: addns.Options{
			Domain:             "example.test",
			RecursionProbeZone: "external.test",
			Bootstrap:          []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")},
		},
		Protection: "gss_seal",
	})
	if options.Hooks.Logger == nil {
		t.Fatal("sdkADOptions did not wire observe.Hooks.Logger")
	}

	client, err := adclient.NewAD(options)
	if err != nil {
		t.Fatalf("adclient.NewAD failed: %v", err)
	}
	if closeErr := client.Close(t.Context()); closeErr != nil {
		t.Fatalf("client.Close failed: %v", closeErr)
	}

	for _, component := range []string{"dns", "discovery", "kerberos", "gssapi", "ldap", "adclient"} {
		tagged := options.Hooks.WithComponent(component)
		tagged.Exchanged(t.Context(), observe.ExchangeEvent{
			Protocol:  component,
			Request:   "probe",
			Server:    "dc1.example.test",
			Transport: "tcp",
			Reason:    "probe_failed",
		}, time.Now().Add(-12*time.Millisecond), errors.New("synthetic"))
	}
	options.Hooks.WithComponent("adclient").Completed(t.Context(), "lookup", time.Now().Add(-5*time.Millisecond), errors.New("synthetic"))

	closeCtx, cancelClose := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancelClose()
	if closeErr := logger.CloseContext(closeCtx); closeErr != nil {
		t.Fatalf("logger.CloseContext failed: %v", closeErr)
	}

	data, err := os.ReadFile(logPath) //nolint:gosec // Test reads its own temporary log file.
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}

	counts := make(map[string]int)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var event logging.Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("unmarshal log event %q: %v", line, err)
		}
		if strings.Contains(event.Message, "component=") {
			t.Fatalf("duplicate component attribute in message: %q", event.Message)
		}
		counts[event.Component]++
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan log file: %v", err)
	}

	for _, component := range []string{"dns", "discovery", "kerberos", "gssapi", "ldap"} {
		if counts[component] != 1 {
			t.Fatalf("component %q logged %d events, want 1", component, counts[component])
		}
	}
	if counts["adclient"] != 2 {
		t.Fatalf("component %q logged %d events, want 2", "adclient", counts["adclient"])
	}
}
