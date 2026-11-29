package winbindquery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/stats"
)

func TestNativeCanceledEnumerationDoesNotFailAdapter(t *testing.T) {
	entered := make(chan struct{})
	r, err := NewWithEnumeration("debian12-amd64", func(ctx context.Context, _ func(context.Context, *identityquery.Service) error) error {
		close(entered)
		<-ctx.Done()
		return ctx.Err()
	}, netutil.Limits{}, true)
	if err != nil {
		t.Fatal(err)
	}
	conn, client := net.Pipe()
	t.Cleanup(func() {
		if closeErr := client.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- errors.Join(r.Serve(ctx, conn), conn.Close()) }()
	if _, err := client.Write(requestPacket(t, r.profile, fixtureRequest(t, r.profile, "INTERFACE_VERSION", "", 0))); err != nil {
		t.Fatal(err)
	}
	if _, err := readReply(client); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(requestPacket(t, r.profile, fixtureRequest(t, r.profile, "SETPWENT", "", 0))); err != nil {
		t.Fatal(err)
	}
	<-entered
	cancel()
	if err := <-done; err != nil {
		t.Fatal("lifecycle/peer cancellation reported as adapter failure", err)
	}
}

func TestNativeEnumerationEOFIsNotRequestFailure(t *testing.T) {
	service, _ := newFixture(t)
	var counters stats.RequestCounters
	r, err := NewWithOptions("debian12-amd64", fixtureBorrow(service), netutil.Limits{}, Options{Enumeration: true, RequestCounters: &counters})
	if err != nil {
		t.Fatal(err)
	}
	conn, client := net.Pipe()
	t.Cleanup(func() {
		if closeErr := client.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	done := make(chan error, 1)
	before := counters.Snapshot()[0]
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { done <- errors.Join(r.Serve(ctx, conn), conn.Close()) }()
	for _, command := range []string{"INTERFACE_VERSION", "SETPWENT", "GETPWENT", "GETPWENT"} {
		if _, err := client.Write(requestPacket(t, r.profile, fixtureRequest(t, r.profile, command, "", 100))); err != nil {
			t.Fatal(err)
		}
		if _, err := readReply(client); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	if closeErr := client.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	after := counters.Snapshot()[0]
	if after.Count-before.Count != 4 || after.Errors != before.Errors {
		t.Fatal("normal enumeration EOF counted as failure", before, after)
	}
}

func TestNativeEnumerationAdmissionReservation(t *testing.T) {
	service, _ := newFixture(t)
	for _, enabled := range []bool{false, true} {
		budget := int64(2 << 20)
		if enabled {
			budget = 4 << 20
		}
		if _, err := NewWithEnumeration("debian12-amd64", fixtureBorrow(service), netutil.Limits{MaxBytes: budget - 1}, enabled); err == nil {
			t.Fatal("undersized reservation accepted", enabled)
		}
		r, err := NewWithEnumeration("debian12-amd64", fixtureBorrow(service), netutil.Limits{MaxBytes: budget}, enabled)
		if err != nil || r.ConnectionReservation() != budget {
			t.Fatal("exact reservation rejected", enabled, err)
		}
	}
}

func TestNativeSessionEnumerationEveryProfile(t *testing.T) {
	for _, profile := range protocol.NativeWinbindProfiles() {
		t.Run(profile.ID(), func(t *testing.T) {
			service, backend := newFixture(t)
			r, err := NewWithEnumeration(profile.ID(), fixtureBorrow(service), netutil.Limits{}, true)
			if err != nil {
				t.Fatal(err)
			}
			var first, second identityquery.EnumerationSession
			defer first.Close()
			defer second.Close()
			send := func(s *identityquery.EnumerationSession, name string, count uint32) ([]byte, error) {
				return r.respond(t.Context(), fixtureRequest(t, profile, name, "", count), s)
			}
			for _, s := range []*identityquery.EnumerationSession{&first, &second} {
				if _, setErr := send(s, "SETPWENT", 0); setErr != nil {
					t.Fatal(setErr)
				}
				row, rowErr := send(s, "GETPWENT", 1)
				if rowErr != nil || binary.LittleEndian.Uint32(row[8:]) != 1 || !bytes.Contains(row[4008:], []byte("EXAMPLE\\alice\x00")) {
					t.Fatal(row, rowErr)
				}
			}
			if _, setErr := send(&first, "SETGRENT", 0); setErr != nil {
				t.Fatal(setErr)
			}
			group, groupErr := send(&first, "GETGRENT", 250)
			if groupErr != nil || binary.LittleEndian.Uint32(group[8:]) != 2 ||
				binary.LittleEndian.Uint32(group[4008+524+520:]) != uint32(len("EXAMPLE\\alice\x00")) ||
				!bytes.Equal(group[4008+2*524:], []byte("EXAMPLE\\alice\x00EXAMPLE\\alice,EXAMPLE\\bob\x00")) {
				t.Fatal("group offsets", group, groupErr)
			}
			if _, setErr := send(&first, "SETGRENT", 0); setErr != nil {
				t.Fatal(setErr)
			}
			names, err := send(&first, "GETGRLST", 250)
			if err != nil || binary.LittleEndian.Uint32(names[8:]) != 2 ||
				binary.LittleEndian.Uint32(names[4008+516:]) != 0 ||
				binary.LittleEndian.Uint32(names[4008+524+516:]) != 0 ||
				binary.LittleEndian.Uint32(names[4008+524+520:]) != 1 ||
				!bytes.Equal(names[4008+2*524:], []byte{0, 0}) {
				t.Fatal("memberless group offsets", names, err)
			}
			row, err := send(&first, "GETPWENT", 250)
			if err != nil || !bytes.Contains(row[4008:], []byte("EXAMPLE\\bob\x00")) {
				t.Fatal(row, err)
			}
			row, err = send(&first, "GETPWENT", 1)
			if identityquery.CodeOf(err) != identityquery.EnumerationEnd || binary.LittleEndian.Uint32(row[4:]) != 0 {
				t.Fatal("native EOF", row, err)
			}
			backend.Revision.Add(1)
			for range 2 {
				row, err = send(&second, "GETPWENT", 1)
				if identityquery.CodeOf(err) != identityquery.Busy || row != nil {
					t.Fatal("source change became EOF/restart", row, err)
				}
			}
		})
	}
}
