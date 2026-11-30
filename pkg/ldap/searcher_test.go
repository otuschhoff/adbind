package ldap

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

func TestSearchWithContextTimeoutLeavesBorrowedConnectionUsable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const budget = 10 * time.Millisecond
		conn, peer := searchTestConnection(t)
		client := NewClient(nil, &mockConnProvider{conn: conn})
		done := make(chan searchTestResult, 1)
		go func() {
			entries, err := client.SearchWithContext(searchTestRequest(), budget)
			done <- searchTestResult{entries: entries, err: err}
		}()
		id := readSearchTestRequest(t, peer)
		writeSearchTestEntry(t, peer, id)
		other := make(chan searchTestResult, 1)
		go func() {
			entries, err := client.Search(searchTestRequest())
			other <- searchTestResult{entries: entries, err: err}
		}()
		next := readSearchTestRequest(t, peer)
		if next == id {
			t.Fatal("concurrent searches used the same message ID")
		}
		time.Sleep(budget - time.Nanosecond)
		synctest.Wait()
		select {
		case result := <-done:
			t.Fatalf("search returned before the deadline: %+v", result)
		default:
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		select {
		case result := <-done:
			if result.entries != nil || !errors.Is(result.err, context.DeadlineExceeded) {
				t.Fatalf("timed-out search returned %+v", result)
			}
		default:
			t.Fatal("search still waiting at the supplied deadline")
		}

		// Neither late entries nor the terminal reply belong to the surviving search.
		writeSearchTestEntry(t, peer, id)
		writeSearchTestDone(t, peer, id, ldap.LDAPResultSuccess)
		synctest.Wait()
		select {
		case result := <-other:
			t.Fatalf("expired message completed the independent search: %+v", result)
		default:
		}
		writeSearchTestEntry(t, peer, next)
		writeSearchTestDone(t, peer, next, ldap.LDAPResultSuccess)
		if result := <-other; result.err != nil || len(result.entries) != 1 {
			t.Fatalf("independent search returned %+v", result)
		}
	})
}

func TestSearchDefaultTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := searchTestConnection(t)
		search := NewSearcher(nil, &mockConnProvider{conn: conn})
		done := make(chan searchTestResult, 1)
		go func() {
			entries, err := search.Search(searchTestRequest())
			done <- searchTestResult{entries: entries, err: err}
		}()
		readSearchTestRequest(t, peer)
		time.Sleep(30*time.Second - time.Nanosecond)
		synctest.Wait()
		select {
		case result := <-done:
			t.Fatalf("default search returned before 30 seconds: %+v", result)
		default:
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		select {
		case result := <-done:
			if result.entries != nil || !errors.Is(result.err, context.DeadlineExceeded) {
				t.Fatalf("default search returned %+v", result)
			}
		default:
			t.Fatal("default search did not expire after 30 seconds")
		}
	})
}

func TestSearchWithContextPreservesLDAPError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := searchTestConnection(t)
		search := NewSearcher(nil, &mockConnProvider{conn: conn})
		done := make(chan searchTestResult, 1)
		go func() {
			entries, err := search.SearchWithContext(searchTestRequest(), time.Second)
			done <- searchTestResult{entries: entries, err: err}
		}()
		id := readSearchTestRequest(t, peer)
		writeSearchTestEntry(t, peer, id)
		writeSearchTestDone(t, peer, id, ldap.LDAPResultInsufficientAccessRights)
		result := <-done
		status, ok := errors.AsType[*ldap.Error](result.err)
		if result.entries != nil || !ok || status.ResultCode != ldap.LDAPResultInsufficientAccessRights {
			t.Fatalf("rejected search returned %+v", result)
		}
	})
}

func TestSearchWithContextRejectsExpiredBudgetAndNilRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := searchTestConnection(t)
		search := NewSearcher(nil, &mockConnProvider{conn: conn})
		for _, timeout := range []time.Duration{0, -time.Nanosecond} {
			if entries, err := search.SearchWithContext(searchTestRequest(), timeout); entries != nil ||
				!errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("search with %v budget = %v, %v", timeout, entries, err)
			}
		}
		entries, err := search.SearchWithContext(nil, time.Second)
		if entries != nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultProtocolError) {
			t.Fatalf("nil request = %v, %v", entries, err)
		}
		if err := peer.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := ber.ReadPacket(peer); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("unexpected wire activity after local rejection: %v", err)
		}
	})
}

func TestSearchPreservesLegacyResultShapeAndSizePolicy(t *testing.T) {
	tests := []struct {
		name    string
		count   int
		enforce bool
		wantErr error
	}{
		{name: "empty success", enforce: true},
		{name: "exact size", count: 1, enforce: true},
		{name: "over size enforced", count: 2, enforce: true, wantErr: ldap.ErrSizeLimitExceeded},
		{name: "over size not enforced", count: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn, peer := searchTestConnection(t)
				search := NewSearcher(nil, &mockConnProvider{conn: conn})
				request := searchTestRequest()
				request.SizeLimit, request.EnforceSizeLimit = 1, tt.enforce
				done := make(chan searchTestResult, 1)
				go func() {
					entries, err := search.Search(request)
					done <- searchTestResult{entries: entries, err: err}
				}()
				id := readSearchTestRequest(t, peer)
				for range tt.count {
					writeSearchTestEntry(t, peer, id)
				}
				writeSearchTestDone(t, peer, id, ldap.LDAPResultSuccess)
				result := <-done
				if tt.wantErr != nil {
					if result.entries != nil || !errors.Is(result.err, tt.wantErr) {
						t.Fatalf("search returned %+v, want %v", result, tt.wantErr)
					}
					return
				}
				if result.err != nil || result.entries == nil || len(result.entries) != tt.count {
					t.Fatalf("search returned %+v, want %d entries", result, tt.count)
				}
			})
		})
	}
}

type searchTestResult struct {
	entries []*ldap.Entry
	err     error
}

func searchTestConnection(t *testing.T) (*ldap.Conn, net.Conn) {
	t.Helper()
	local, peer := net.Pipe()
	conn := ldap.NewConn(local, false)
	conn.Start()
	t.Cleanup(func() {
		if err := peer.Close(); err != nil {
			t.Error(err)
		}
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	return conn, peer
}

func searchTestRequest() *ldap.SearchRequest {
	return &ldap.SearchRequest{
		BaseDN: "dc=example,dc=test", Scope: ldap.ScopeBaseObject, Filter: "(objectClass=*)",
	}
}

func readSearchTestRequest(t *testing.T, peer net.Conn) int64 {
	t.Helper()
	packet, err := ber.ReadPacket(peer)
	if err != nil {
		t.Fatal(err)
	}
	if len(packet.Children) < 2 || packet.Children[1].Tag != ldap.ApplicationSearchRequest {
		t.Fatal("expected an LDAP search request")
	}
	id, ok := packet.Children[0].Value.(int64)
	if !ok {
		t.Fatal("missing LDAP message ID")
	}
	return id
}

func writeSearchTestEntry(t *testing.T, peer net.Conn, id int64) {
	t.Helper()
	entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
	entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "dc=example,dc=test", ""))
	entry.AppendChild(ber.NewSequence(""))
	writeSearchTestPacket(t, peer, id, entry)
}

func writeSearchTestDone(t *testing.T, peer net.Conn, id int64, code uint16) {
	t.Helper()
	done := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultDone, nil, "")
	done.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), ""))
	done.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	done.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	writeSearchTestPacket(t, peer, id, done)
}

func writeSearchTestPacket(t *testing.T, peer net.Conn, id int64, body *ber.Packet) {
	t.Helper()
	packet := ber.NewSequence("")
	packet.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	packet.AppendChild(body)
	if _, err := peer.Write(packet.Bytes()); err != nil {
		t.Fatal(err)
	}
}
