package sssdquery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/stats"
)

func TestSSSDEnumerationEOFIsNotRequestFailure(t *testing.T) {
	service, _ := querytest.New(t)
	var counters stats.RequestCounters
	r, err := NewWithOptions("debian12-amd64", querytest.Borrow(service), netutil.Limits{}, Options{Enumeration: true, RequestCounters: &counters})
	if err != nil {
		t.Fatal(err)
	}
	conn, client := net.Pipe()
	defer func() {
		if err := client.Close(); err != nil {
			t.Errorf("close enumeration test client: %v", err)
		}
	}()
	done := make(chan error, 1)
	before := counters.Snapshot()[0]
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { done <- errors.Join(r.Serve(ctx, conn), conn.Close()) }()
	for _, command := range []uint32{0x13, 0x14, 0x14} {
		var body []byte
		if command == 0x14 {
			body = word(100)
		}
		frame, err := protocol.MarshalSSSDResponse(command, 0, body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write(frame); err != nil {
			t.Fatal(err)
		}
		var header [16]byte
		if _, err := io.ReadFull(client, header[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := io.CopyN(io.Discard, client, int64(binary.LittleEndian.Uint32(header[:])-16)); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	after := counters.Snapshot()[0]
	if after.Count-before.Count != 3 || after.Errors != before.Errors {
		t.Fatal("normal enumeration EOF counted as failure", before, after)
	}
}

func TestSSSDEnumerationErrorsPreserveIncompleteStatus(t *testing.T) {
	for _, code := range []identityquery.Code{identityquery.Unsupported, identityquery.InvalidMapping, identityquery.Denied, identityquery.TooLarge, identityquery.Unavailable, identityquery.Deadline} {
		t.Run(string(code), func(t *testing.T) {
			service, backend := querytest.New(t)
			backend.Fail = &identityquery.Error{Code: code}
			r, err := NewWithEnumeration("debian12-amd64", querytest.Borrow(service), netutil.Limits{}, true)
			if err != nil {
				t.Fatal(err)
			}
			var session identityquery.EnumerationSession
			defer session.Close()
			reply, err := r.respond(t.Context(), &protocol.SSSDRequest{Command: 0x13}, &session)
			if identityquery.CodeOf(err) != code || len(reply) != 16 || binary.LittleEndian.Uint32(reply[8:]) != errAgain {
				t.Fatal("failure lost cause or became EOF", err, reply)
			}
		})
	}
}

func TestSSSDEnumerationAdmissionReservation(t *testing.T) {
	service, _ := querytest.New(t)
	for _, enabled := range []bool{false, true} {
		budget := int64(2 << 20)
		if enabled {
			budget = 4 << 20
		}
		if _, err := NewWithEnumeration("debian12-amd64", querytest.Borrow(service), netutil.Limits{MaxBytes: budget - 1}, enabled); err == nil {
			t.Fatal("undersized reservation accepted", enabled)
		}
		r, err := NewWithEnumeration("debian12-amd64", querytest.Borrow(service), netutil.Limits{MaxBytes: budget}, enabled)
		if err != nil || r.ConnectionReservation() != budget {
			t.Fatal("exact reservation rejected", enabled, err)
		}
	}
}

func TestSSSDSessionEnumerationEveryProfile(t *testing.T) {
	for _, profile := range protocol.SSSDProfiles() {
		t.Run(profile.ID(), func(t *testing.T) {
			service, backend := querytest.New(t)
			r, err := NewWithEnumeration(profile.ID(), querytest.Borrow(service), netutil.Limits{}, true)
			if err != nil {
				t.Fatal(err)
			}

			var first, second identityquery.EnumerationSession
			defer first.Close()
			defer second.Close()
			send := func(s *identityquery.EnumerationSession, command uint32, body []byte) ([]byte, error) {
				return r.respond(t.Context(), &protocol.SSSDRequest{Command: command, Body: body}, s)
			}
			for _, s := range []*identityquery.EnumerationSession{&first, &second} {
				if _, startErr := send(s, 0x13, nil); startErr != nil {
					t.Fatal(startErr)
				}
				row, rowErr := send(s, 0x14, word(1))
				if rowErr != nil || binary.LittleEndian.Uint32(row[16:]) != 1 || !bytes.Contains(row, text("alice@example.test")) {
					t.Fatal(row, rowErr)
				}
			}
			if _, groupStartErr := send(&first, 0x23, nil); groupStartErr != nil {
				t.Fatal(groupStartErr)
			}
			group, err := send(&first, 0x24, word(1))
			if err != nil || !bytes.Contains(group, text("primary@example.test")) {
				t.Fatal(group, err)
			}
			row, err := send(&first, 0x14, word(1))
			if err != nil || !bytes.Contains(row, text("bob@example.test")) {
				t.Fatal(row, err)
			}
			row, err = send(&first, 0x14, word(1))
			if identityquery.CodeOf(err) != identityquery.EnumerationEnd || !bytes.Equal(row[16:], make([]byte, 8)) {
				t.Fatal("EOF", row, err)
			}
			backend.Revision.Add(1)
			for range 2 {
				row, err = send(&second, 0x14, word(1))
				if identityquery.CodeOf(err) != identityquery.Busy || len(row) != 16 || binary.LittleEndian.Uint32(row[8:]) != errAgain {
					t.Fatal("source change became EOF/restart", row, err)
				}
			}
			for _, command := range []uint32{0x13, 0x15, 0x23, 0x25} {
				if _, err := send(&first, command, nil); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
