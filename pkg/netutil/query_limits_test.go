package netutil

import (
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestChildLimitsInheritAndEnforceExactAggregateCeilings(t *testing.T) {
	parent := Limits{
		MaxConnections: 8, MaxWorkers: 4, MaxBytes: 1024,
		IOTimeout: time.Second, RequestTimeout: 2 * time.Second, ShutdownTimeout: 3 * time.Second,
	}
	inherited, err := ChildLimits(parent, Limits{})
	if err != nil || !reflect.DeepEqual(parent, inherited) {
		t.Fatal("omitted endpoint policy did not inherit aggregate", inherited, err)
	}
	exact, err := ChildLimits(parent, parent)
	if err != nil || !reflect.DeepEqual(exact, parent) {
		t.Fatal("exact aggregate ceiling was refused", exact, err)
	}
	for _, mutate := range []func(*Limits){
		func(l *Limits) { l.MaxConnections++ }, func(l *Limits) { l.MaxWorkers++ }, func(l *Limits) { l.MaxBytes++ },
		func(l *Limits) { l.IOTimeout++ }, func(l *Limits) { l.RequestTimeout++ }, func(l *Limits) { l.ShutdownTimeout++ },
		func(l *Limits) { l.MaxWorkers = -1 }, func(l *Limits) { l.MaxBytes = -1 }, func(l *Limits) { l.IOTimeout = -1 },
	} {
		child := parent
		mutate(&child)
		if _, err := ChildLimits(parent, child); err == nil {
			t.Fatal("invalid/excessive child limit accepted", child)
		}
	}
	if _, err := ChildLimits(Limits{MaxWorkers: -1}, Limits{}); err == nil {
		t.Fatal("invalid parent silently became defaults")
	}
}

func TestUnixSocketPathExactByteCeiling(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux query socket policy")
	}
	for _, path := range []string{"/run/query", "/" + strings.Repeat("a", MaxUnixSocketPathBytes-1)} {
		if err := ValidateUnixSocketPath(path); err != nil {
			t.Fatal("valid socket path rejected", len(path), err)
		}
	}
	for _, path := range []string{
		"", "/", "relative", "/run/../query", "/run/query/", "/run/\x00query",
		"/" + strings.Repeat("a", MaxUnixSocketPathBytes), "/" + strings.Repeat("\u00e9", MaxUnixSocketPathBytes/2+1),
	} {
		if err := ValidateUnixSocketPath(path); err == nil {
			t.Fatal("unsafe/oversized byte path accepted", len(path))
		}
	}
}
