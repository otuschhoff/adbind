//go:build !windows

package join

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/ldap/v3"
)

func TestSPNDeleteThroughOperationDirectory(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name         string
		reply        uint16
		cancelReply  bool
		stillPresent bool
	}{
		{name: "absent", reply: ldap.LDAPResultNoSuchAttribute},
		{name: "absent reply but still present", reply: ldap.LDAPResultNoSuchAttribute, stillPresent: true},
		{name: "canceled with absent reply", reply: ldap.LDAPResultNoSuchAttribute, cancelReply: true},
		{name: "access denied", reply: ldap.LDAPResultInsufficientAccessRights},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			const (
				base = "DC=example,DC=com"
				spn  = "HTTP/host1.example.com"
			)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tx, original := recoveryFixture(t)
			t.Cleanup(func() {
				if err := tx.finish(); err != nil {
					t.Error(err)
				}
			})
			entry := testComputerEntry()
			_, guid, err := computerIdentityValues(entry)
			if err != nil {
				t.Fatal(err)
			}
			target := "<GUID=" + guid + ">"
			values := make(map[string][]string, len(entry.Attributes))
			for _, attribute := range entry.Attributes {
				values[attribute.Name] = attribute.Values
			}
			if !tt.stillPresent {
				delete(values, "servicePrincipalName")
			}
			var modifies, searches atomic.Int32
			server := ldaptest.Start(nil, t, "127.0.0.1", func(packet *ber.Packet) []byte {
				op := packet.Children[1]
				switch op.Tag { //nolint:exhaustive // Only LDAP application requests are relevant to this peer.
				case ldap.ApplicationBindRequest:
					return ldaptest.Result(packet, ldap.ApplicationBindResponse, ldap.LDAPResultSuccess)
				case ldap.ApplicationModifyRequest:
					modifies.Add(1)
					assertSPNDeleteRequest(t, op, target, spn)
					if tt.cancelReply {
						// Force both the LDAP reply and context error through Modify's join.
						cancel()
					}
					return ldaptest.Result(packet, ldap.ApplicationModifyResponse, tt.reply)
				case ldap.ApplicationSearchRequest:
					searches.Add(1)
					return ldaptest.Search(packet, ldap.NewEntry(entry.DN, values))
				default:
					t.Errorf("unexpected LDAP request tag %d", op.Tag)
					return nil
				}
			})
			ca := filepath.Join(filepath.Dir(tx.record.Keytab), "ca.pem")
			if writeErr := os.WriteFile(ca, server.CAPEM, 0o600); writeErr != nil {
				t.Fatal(writeErr)
			}
			conn, err := connectAdminLDAPContext(ctx, nil, server.URL, "127.0.0.1", "admin@example.com", "fixture admin", ca)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if closeErr := conn.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			}()
			conn.SetTimeout(5 * time.Second)
			directory := operationDirectory{ctx: ctx, conn: conn, tx: tx}
			removed, err := deleteSPNFromComputer(directory, target, spn)
			if removed || modifies.Load() != 1 || searches.Load() != 0 || server.PlainOperations.Load() != 0 {
				t.Fatalf("delete = (%t, %v), modifies=%d, searches=%d, plaintext=%d", removed, err,
					modifies.Load(), searches.Load(), server.PlainOperations.Load())
			}
			switch {
			case tt.cancelReply || tt.reply != ldap.LDAPResultNoSuchAttribute:
				result, ok := errors.AsType[*ldap.Error](err)
				if !ok || result.ResultCode != tt.reply || errors.Is(err, context.Canceled) != tt.cancelReply {
					t.Fatalf("delete discarded rejection or cancellation: %v", err)
				}
			case err != nil:
				t.Fatalf("already-absent delete failed: %v", err)
			default:
				readErr := verifySPNDirectoryState(directory, base, "HOST1$", entry, spn, false)
				if (readErr != nil) != tt.stillPresent || searches.Load() != 1 || modifies.Load() != 1 {
					t.Fatalf("readback = %v, modifies=%d, searches=%d", readErr, modifies.Load(), searches.Load())
				}
				if tt.stillPresent && !strings.Contains(readErr.Error(), "protected SPN readback does not confirm") {
					t.Fatalf("readback failed for the wrong reason: %v", readErr)
				}
			}
			if tx.record.Stage != "attributes_attempted" {
				t.Fatalf("delete recorded confirmation without publication checks: %s", tx.record.Stage)
			}
			active, err := os.ReadFile(tx.record.Keytab)
			if err != nil || !bytes.Equal(active, original) {
				t.Fatalf("delete helper altered the active keytab: %v", err)
			}
		})
	}
}

func assertSPNDeleteRequest(t *testing.T, op *ber.Packet, target, spn string) {
	t.Helper()
	if len(op.Children) != 2 || op.Children[0].Value != target || len(op.Children[1].Children) != 1 {
		t.Error("expected a single change on the GUID-pinned computer")
		return
	}
	change := op.Children[1].Children[0]
	if len(change.Children) != 2 || change.Children[0].Value != int64(ldap.DeleteAttribute) {
		t.Error("expected a delete change")
		return
	}
	attribute := change.Children[1]
	if len(attribute.Children) != 2 || attribute.Children[0].Value != "servicePrincipalName" ||
		len(attribute.Children[1].Children) != 1 || attribute.Children[1].Children[0].Value != spn {
		t.Error("expected deletion of exactly the requested SPN")
	}
}

func TestPasswordWireIntentAndAmbiguousFailureRetainKeys(t *testing.T) {
	for _, failure := range []string{"none", "before_submission", "reply_error", "after_reply"} {
		t.Run(failure, func(t *testing.T) {
			tx, _ := recoveryFixture(t)
			var submissions atomic.Int32
			server := ldaptest.Start(nil, t, "127.0.0.1", func(packet *ber.Packet) []byte {
				if packet.Children[1].Tag == ldap.ApplicationBindRequest {
					return ldaptest.Result(packet, ldap.ApplicationBindResponse, 0)
				}
				if packet.Children[1].Tag != ldap.ApplicationModifyRequest {
					return nil
				}
				submissions.Add(1)
				body, err := os.ReadFile(filepath.Join(tx.dir, "journal.json"))
				var record recoveryRecord
				if err != nil || json.Unmarshal(body, &record) != nil || record.Stage != "password_attempted" {
					t.Error("password submission preceded durable intent")
				}
				if info, err := os.Stat(filepath.Join(tx.dir, "candidate.keytab")); err != nil || info.Mode().Perm() != 0o600 {
					t.Error("password reset had no private recoverable keys")
				}
				if failure == "reply_error" {
					return ldaptest.ResultWithDiagnostic(packet, ldap.ApplicationModifyResponse, ldap.LDAPResultUnwillingToPerform, "new fixture secret")
				}
				return ldaptest.Result(packet, ldap.ApplicationModifyResponse, 0)
			})
			ca := filepath.Join(filepath.Dir(tx.record.Keytab), "ca.pem")
			if err := os.WriteFile(ca, server.CAPEM, 0o600); err != nil {
				t.Fatal(err)
			}
			conn, err := connectAdminLDAPContext(t.Context(), nil, server.URL, "127.0.0.1", "admin@example.com", "fixture admin", ca)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if closeErr := conn.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			}()
			tx.hook = func(event string) error {
				if failure == "before_submission" && event == "password_attempted" ||
					failure == "after_reply" && event == "password_confirmed" {
					return errors.New("injected new fixture secret")
				}
				return nil
			}
			directory := operationDirectory{ctx: t.Context(), conn: conn, tx: tx}
			err = setComputerPassword(directory, "<GUID=04030201-0605-0807-090a-0b0c0d0e0f10>", "new fixture secret")
			switch failure {
			case "none":
				if err != nil || tx.record.Stage != "password_confirmed" || submissions.Load() != 1 {
					t.Fatal("confirmed reply lost durable stage", err)
				}
			default:
				err = tx.failure(err)
				if err == nil || errors.Is(err, ErrRecoveryRequired) != (failure != "before_submission") ||
					failure != "before_submission" && strings.Contains(err.Error(), "new fixture secret") {
					t.Fatal("wire failure had false success, lost keys or leaked a secret", err)
				}
				if failure == "before_submission" && submissions.Load() != 0 {
					t.Fatal("failed durable intent still submitted a password")
				}
			}
			if err := tx.finish(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAdminBindCancellationJoinsConnection(t *testing.T) {
	started := make(chan struct{}, 1)
	server := ldaptest.Start(nil, t, "127.0.0.1", func(packet *ber.Packet) []byte {
		if packet.Children[1].Tag == ldap.ApplicationBindRequest {
			started <- struct{}{}
		}
		return nil
	})
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, server.CAPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	type bindResult struct {
		err      error
		closeErr error
	}
	done := make(chan bindResult, 1)
	go func() {
		conn, err := connectAdminLDAPContext(ctx, nil, server.URL, "127.0.0.1", "admin@example.com", "fixture admin", ca)
		var closeErr error
		if conn != nil {
			closeErr = conn.Close()
		}
		done <- bindResult{err: err, closeErr: closeErr}
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("protected Bind did not start")
	}
	cancel()
	select {
	case result := <-done:
		if result.closeErr != nil {
			t.Error(result.closeErr)
		}
		if !errors.Is(result.err, context.Canceled) {
			t.Fatal("canceled Bind lost command cancellation", result.err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled administrative Bind exceeded one-second cleanup gate")
	}
}

func TestJoinOperationNilAndPreCanceledGuards(t *testing.T) {
	var dir operationDirectory
	if err := dir.Add(nil); err == nil {
		t.Fatal("expected error from nil Add")
	}
	if err := dir.Modify(nil); err == nil {
		t.Fatal("expected error from nil Modify")
	}
	closeDirectoryOnExit(t.Context(), nil, nil)()

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := runJoinOperation(canceled, nil, Options{}, joinOperationDependencies{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("runJoinOperation(canceled) = %v, want context.Canceled", err)
	}
}

func TestAdministrativeBindDiagnosticCannotReflectPassword(t *testing.T) {
	server := ldaptest.Start(nil, t, "127.0.0.1", func(packet *ber.Packet) []byte {
		return ldaptest.ResultWithDiagnostic(packet, ldap.ApplicationBindResponse, ldap.LDAPResultInvalidCredentials, "fixture admin secret")
	})
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, server.CAPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	conn, err := connectAdminLDAPContext(t.Context(), nil, server.URL, "127.0.0.1", "admin@example.com", "fixture admin secret", ca)
	if conn != nil {
		if closeErr := conn.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}
	var result *ldap.Error
	if err == nil || strings.Contains(err.Error(), "fixture admin secret") || !errors.As(err, &result) || result.ResultCode != ldap.LDAPResultInvalidCredentials {
		t.Fatal("administrative diagnostic leaked password or lost LDAP result", err)
	}
}

func TestCandidateTGTDeadlineCancelsAndDrainsKDC(t *testing.T) {
	tx, _ := recoveryFixture(t)
	defer func() {
		if finishErr := tx.finish(); finishErr != nil {
			t.Error(finishErr)
		}
	}()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := listener.Close(); closeErr != nil {
			t.Errorf("close: %v", closeErr)
		}
	}()
	started := make(chan struct{})
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() {
			if closeErr := conn.Close(); closeErr != nil {
				t.Errorf("close: %v", closeErr)
			}
		}()
		if deadlineErr := conn.SetDeadline(time.Now().Add(time.Second)); deadlineErr != nil {
			t.Errorf("set deadline: %v", deadlineErr)
			return
		}
		var prefix [4]byte
		if _, readErr := io.ReadFull(conn, prefix[:]); readErr != nil {
			return
		}
		close(started)
		if _, copyErr := io.Copy(io.Discard, conn); copyErr != nil {
			t.Errorf("copy: %v", copyErr)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	begin := time.Now()
	err = verifyCandidateTGT(ctx, nil, &resolvedOptions{Domain: "example.com", ComputerPrincipal: "HOST1$@EXAMPLE.COM", routing: dcrouter.NewOwner(nil)},
		filepath.Join(tx.dir, "candidate.keytab"), listener.Addr().String())
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(begin) > time.Second {
		t.Fatal("candidate TGT ignored command deadline or leaked a retry", err)
	}
	select {
	case <-started:
	default:
		t.Fatal("TGT deadline test never reached its KDC")
	}
	select {
	case <-drained:
	case <-time.After(time.Second):
		t.Fatal("candidate TGT left upstream socket/worker alive")
	}
}

func TestCanceledJoinAndSPNRefuseBeforeInputOrNetwork(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, call := range []func() error{
		func() error { _, err := Run(ctx, nil, Options{}); return err },
		func() error { _, err := AddSPN(ctx, nil, AddSPNOptions{}); return err },
		func() error { _, err := DeleteSPN(ctx, nil, DeleteSPNOptions{}); return err },
		func() error { _, err := ListSPNs(ctx, nil, ListSPNOptions{}); return err },
	} {
		if err := call(); !errors.Is(err, context.Canceled) {
			t.Fatal("canceled operation performed configuration/input work", err)
		}
	}
}
