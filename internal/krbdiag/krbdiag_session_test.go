package krbdiag

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	appconfig "github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
	"github.com/otuschhoff/ldap/v3"
)

func TestReportDiagnosticResult(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		before   bool
		deadline bool
		during   bool
		failed   bool
		short    bool
	}{
		{name: "pre-canceled", before: true},
		{name: "pre-expired", before: true, deadline: true},
		{name: "live-report"},
		{name: "canceled-during-report", during: true},
		{name: "failed-write", failed: true},
		{name: "short-write", short: true},
		{name: "canceled-and-failed-write", during: true, failed: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cause := &os.PathError{Op: "cancel", Path: test.name, Err: os.ErrPermission}
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			if test.deadline {
				var stop context.CancelFunc
				ctx, stop = context.WithDeadlineCause(ctx, time.Now().Add(-time.Second), cause)
				defer stop()
			} else if test.before {
				cancel(cause)
			}
			calls := 0
			writeFailure := &os.PathError{Op: "write", Path: "diagnostic-stderr", Err: io.ErrClosedPipe}
			out := reportWriterFunc(func(p []byte) (int, error) {
				calls++
				if test.during {
					cancel(cause)
				}
				switch {
				case test.failed:
					return 0, writeFailure
				case test.short:
					return len(p) - 1, nil
				default:
					return len(p), nil
				}
			})
			err := reportDiagnosticResult(ctx, out, "fixture\n")
			wantCalls := 1
			if test.before {
				wantCalls = 0
			}
			if calls != wantCalls {
				t.Fatalf("report calls=%d, want %d", calls, wantCalls)
			}
			if test.before || test.during {
				sentinel := context.Canceled
				if test.deadline {
					sentinel = context.DeadlineExceeded
				}
				if !errors.Is(err, sentinel) || !errors.Is(err, cause) {
					t.Fatalf("report boundary lost caller cancellation: %v", err)
				}
			}
			switch {
			case test.failed && !errors.Is(err, writeFailure):
				t.Fatalf("report discarded the write failure: %v", err)
			case test.short && !errors.Is(err, io.ErrShortWrite):
				t.Fatalf("report accepted a short write: %v", err)
			case !test.failed && !test.short && !test.before && !test.during && err != nil:
				t.Fatalf("live report failed: %v", err)
			}
		})
	}
}

func TestDiagnosticServiceTicketBoundaries(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		before   bool
		during   bool
		deadline bool
		fail     bool
	}{
		{name: "pre-canceled", before: true},
		{name: "pre-expired", before: true, deadline: true},
		{name: "canceled-success", during: true},
		{name: "canceled-failure", during: true, fail: true},
		{name: "deadline-success", during: true, deadline: true},
		{name: "live-success"},
		{name: "live-failure", fail: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				cause := &os.PathError{Op: "cancel", Path: test.name, Err: os.ErrPermission}
				ticketCause := &net.OpError{Op: "read", Net: "tcp", Err: io.ErrUnexpectedEOF}
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				if test.deadline {
					delay := time.Second
					if test.before {
						delay = -time.Second
					}
					var stop context.CancelFunc
					ctx, stop = context.WithDeadlineCause(ctx, time.Now().Add(delay), cause)
					defer stop()
				} else if test.before {
					cancel(cause)
				}
				calls := 0
				keyBytes := []byte{0, 0xff}
				ticket, key, err := diagnosticServiceTicket(ctx, "ldap/dc", func(spn string) (messages.Ticket, types.EncryptionKey, error) {
					calls++
					if spn != "ldap/dc" {
						t.Errorf("ticket SPN=%q", spn)
					}
					if test.during {
						if test.deadline {
							time.Sleep(time.Second)
							synctest.Wait()
						} else {
							cancel(cause)
						}
					}
					var acquireErr error
					if test.fail {
						acquireErr = ticketCause
					}
					var ticket messages.Ticket
					ticket.Realm = "TEST"
					return ticket, types.EncryptionKey{KeyType: 18, KeyValue: keyBytes}, acquireErr
				})
				wantCalls := 1
				if test.before {
					wantCalls = 0
				}
				if calls != wantCalls {
					t.Fatalf("ticket calls=%d, want %d", calls, wantCalls)
				}
				if test.before || test.during {
					sentinel := context.Canceled
					if test.deadline {
						sentinel = context.DeadlineExceeded
					}
					if !errors.Is(err, sentinel) || !errors.Is(err, cause) {
						t.Fatalf("ticket boundary lost cancellation: %v", err)
					}
				} else if (err != nil) != test.fail {
					t.Fatalf("live ticket result=%v", err)
				}
				if test.fail && !errors.Is(err, ticketCause) {
					t.Fatalf("ticket boundary dropped transport failure: %v", err)
				}
				if test.before || test.during {
					if ticket.Realm != "" || key.KeyType != 0 || key.KeyValue != nil {
						t.Fatal("canceled ticket boundary published acquired values")
					}
				} else if ticket.Realm != "TEST" || key.KeyType != 18 || !bytes.Equal(key.KeyValue, keyBytes) {
					t.Fatal("ticket boundary changed acquired values")
				}
				if !bytes.Equal(keyBytes, []byte{0, 0xff}) {
					t.Fatal("ticket boundary mutated the borrowed key")
				}
			})
		})
	}
}

func TestTrySPNCandidateCausesAndCleanup(t *testing.T) {
	t.Parallel()
	networkErr := &net.OpError{
		Op:   "read",
		Net:  "tcp",
		Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 88},
		Err:  context.DeadlineExceeded,
	}
	rejection := errors.New("synthetic authentication rejection")
	ldapErr := &ldap.Error{ResultCode: ldap.LDAPResultInvalidCredentials, Err: rejection}
	candidates := []string{"ldap/a@REALM", "ldap/a@REALM", "ldap/quoted\"\n@REALM"}
	causes := []error{fmt.Errorf("ticket: %w", networkErr), fmt.Errorf("bind: %w", ldapErr), networkErr}
	calls := []string{}
	spn, operationErr := trySPNCandidates(t.Context(), candidates, "synthetic phase failure", func(candidate string) error {
		index := len(calls)
		calls = append(calls, candidate)
		if index >= len(causes) {
			t.Fatalf("candidate failure replayed an operation: %v", calls)
		}
		return causes[index]
	})
	if spn != "" || operationErr == nil || !slices.Equal(calls, candidates) {
		t.Fatalf("failed selection=%q error=%v calls=%v", spn, operationErr, calls)
	}
	for _, cause := range causes {
		if !errors.Is(operationErr, cause) {
			t.Fatalf("candidate aggregation lost cause %v: %v", cause, operationErr)
		}
	}
	closeCalls := 0
	closeErr := errors.New("synthetic connection close failure")
	result := finishLDAPDiagnostic(diagnosticCloseFunc(func() error {
		closeCalls++
		return closeErr
	}), operationErr)
	cleanupErr := &os.PathError{Op: "remove", Path: "synthetic-krb5.conf", Err: os.ErrPermission}
	result = errors.Join(result, cleanupErr)
	if closeCalls != 1 || !slices.Equal(calls, candidates) {
		t.Fatalf("cleanup retried an attempt or close: attempts=%v closes=%d", calls, closeCalls)
	}
	for _, cause := range []error{operationErr, networkErr, ldapErr, rejection, closeErr, cleanupErr, os.ErrPermission} {
		if !errors.Is(result, cause) {
			t.Fatalf("cleanup lost a candidate/cleanup cause %v: %v", cause, result)
		}
	}
	networkCause, hasNetworkCause := errors.AsType[*net.OpError](result)
	if !hasNetworkCause || networkCause != networkErr || !errors.Is(result, context.DeadlineExceeded) {
		t.Fatalf("typed network provenance lost after cleanup: %v", result)
	}
	ldapCause, hasLDAPCause := errors.AsType[*ldap.Error](result)
	if !hasLDAPCause || ldapCause != ldapErr {
		t.Fatalf("typed LDAP rejection lost after cleanup: %v", result)
	}
	wantDetails := []string{}
	for index, cause := range causes {
		wantDetails = append(wantDetails, fmt.Sprintf("SPN %q: %v", candidates[index], cause))
	}
	if want := "synthetic phase failure: " + strings.Join(wantDetails, "\n"); operationErr.Error() != want {
		t.Fatalf("candidate context/order changed: got %q, want %q", operationErr.Error(), want)
	}
}

type diagnosticCloseFunc func() error

func (closeConnection diagnosticCloseFunc) Close() error { return closeConnection() }

func TestRunDiagnosticLDAPSession(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name        string
		before      bool
		during      bool
		duringClose bool
		expired     bool
		operation   bool
		closeFail   bool
		abortFail   bool
	}{
		{name: "success"},
		{name: "operation-failure", operation: true},
		{name: "close-failure", closeFail: true},
		{name: "pre-canceled", before: true},
		{name: "pre-expired", before: true, expired: true},
		{name: "canceled-apparent-success", during: true},
		{name: "canceled-rejection", during: true, operation: true},
		{name: "canceled-all-causes", during: true, operation: true, closeFail: true, abortFail: true},
		{name: "canceled-during-cleanup", duringClose: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				cause := &os.PathError{Op: "cancel", Path: test.name, Err: os.ErrPermission}
				operationErr := &ldap.Error{ResultCode: ldap.LDAPResultInvalidCredentials, Err: os.ErrPermission}
				closeErr := &net.OpError{Op: "close", Net: "tcp", Err: io.ErrUnexpectedEOF}
				abortErr := &os.PathError{Op: "close", Path: "physical-socket", Err: os.ErrPermission}
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				if test.before {
					if test.expired {
						var stop context.CancelFunc
						ctx, stop = context.WithDeadlineCause(ctx, time.Now().Add(-time.Second), cause)
						defer stop()
					} else {
						cancel(cause)
					}
				}
				closeCalls, abortCalls, attemptCalls := 0, 0, 0
				var events []string
				conn := diagnosticCloseFunc(func() error {
					closeCalls++
					events = append(events, "ldap-close")
					if test.duringClose {
						cancel(cause)
					}
					if test.closeFail {
						return closeErr
					}
					return nil
				})
				socket := diagnosticCloseFunc(func() error {
					abortCalls++
					events = append(events, "socket-abort")
					if test.abortFail {
						return abortErr
					}
					return nil
				})
				result := runDiagnosticLDAPSession(ctx, conn, socket, func() error {
					attemptCalls++
					events = append(events, "attempt")
					if test.during {
						cancel(cause)
						synctest.Wait()
					}
					if test.operation {
						return operationErr
					}
					return nil
				})
				wantAttempts, wantAborts := 1, 0
				wantEvents := []string{"attempt", "ldap-close"}
				if test.before {
					wantAttempts = 0
					wantEvents = []string{"ldap-close"}
				} else if test.during {
					wantAborts = 1
					wantEvents = []string{"attempt", "socket-abort", "ldap-close"}
				}
				if closeCalls != 1 || abortCalls != wantAborts || attemptCalls != wantAttempts || !slices.Equal(events, wantEvents) {
					t.Fatalf("session attempts=%d aborts=%d closes=%d events=%v", attemptCalls, abortCalls, closeCalls, events)
				}
				if test.before || test.during || test.duringClose {
					sentinel := context.Canceled
					if test.expired {
						sentinel = context.DeadlineExceeded
					}
					if !errors.Is(result, sentinel) || !errors.Is(result, cause) {
						t.Fatalf("session lost caller cancellation: %v", result)
					}
				} else if !test.operation && !test.closeFail && result != nil {
					t.Fatalf("successful session failed: %v", result)
				}
				for _, known := range []struct {
					present bool
					err     error
				}{{test.operation, operationErr}, {test.closeFail, closeErr}, {test.abortFail, abortErr}} {
					if known.present && !errors.Is(result, known.err) {
						t.Fatalf("session dropped known cause %v: %v", known.err, result)
					}
				}
				cancel(cause)
				synctest.Wait()
				if abortCalls != wantAborts || closeCalls != 1 {
					t.Fatal("session callback survived return")
				}
			})
		})
	}
}

func TestRunDiagnosticLDAPSessionJoinsAbort(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		cause := &os.PathError{Op: "cancel", Path: "joined-abort", Err: os.ErrPermission}
		closeErr := &net.OpError{Op: "close", Net: "tcp", Err: io.ErrUnexpectedEOF}
		entered, release := make(chan struct{}), make(chan struct{})
		result := make(chan error, 1)
		closeCalls := 0
		go func() {
			result <- runDiagnosticLDAPSession(ctx, diagnosticCloseFunc(func() error {
				closeCalls++
				return nil
			}), diagnosticCloseFunc(func() error {
				close(entered)
				<-release
				return closeErr
			}), func() error {
				<-entered
				return nil
			})
		}()
		synctest.Wait()
		cancel(cause)
		<-entered
		synctest.Wait()
		select {
		case err := <-result:
			t.Errorf("session returned before abort completed: %v", err)
		default:
		}
		if closeCalls != 0 {
			t.Error("LDAP cleanup raced the pending physical abort")
		}
		close(release)
		err := <-result
		if closeCalls != 1 || !errors.Is(err, cause) || !errors.Is(err, context.Canceled) || !errors.Is(err, closeErr) {
			t.Fatalf("joined abort closes=%d error=%v", closeCalls, err)
		}
	})
}

func TestDiagnosticTicketCancellationWaitsForAcquisition(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		cause := &os.PathError{Op: "cancel", Path: "pending-ticket", Err: os.ErrPermission}
		ticketErr := &net.OpError{Op: "read", Net: "tcp", Err: io.ErrUnexpectedEOF}
		entered, release := make(chan struct{}), make(chan struct{})
		result := make(chan error, 1)
		closeCalls, abortCalls, ticketCalls, bindCalls := 0, 0, 0, 0
		go func() {
			result <- runDiagnosticLDAPSession(ctx, diagnosticCloseFunc(func() error {
				closeCalls++
				return nil
			}), diagnosticCloseFunc(func() error {
				abortCalls++
				return nil
			}), func() error {
				_, err := trySPNCandidates(ctx, []string{"ldap/one", "ldap/must-not-attempt"}, "bind phase", func(spn string) error {
					_, _, acquireErr := diagnosticServiceTicket(ctx, spn, func(string) (messages.Ticket, types.EncryptionKey, error) {
						ticketCalls++
						close(entered)
						<-release
						return messages.Ticket{}, types.EncryptionKey{}, ticketErr
					})
					if acquireErr != nil {
						return acquireErr
					}
					bindCalls++
					return nil
				})
				return err
			})
		}()
		<-entered
		cancel(cause)
		synctest.Wait()
		if abortCalls != 1 || closeCalls != 0 {
			t.Errorf("pending ticket aborts=%d LDAP closes=%d", abortCalls, closeCalls)
		}
		select {
		case err := <-result:
			t.Errorf("returned before synchronous ticket acquisition completed: %v", err)
		default:
		}
		close(release)
		err := <-result
		if ticketCalls != 1 || bindCalls != 0 || closeCalls != 1 || abortCalls != 1 ||
			!errors.Is(err, cause) || !errors.Is(err, context.Canceled) || !errors.Is(err, ticketErr) {
			t.Fatalf("ticket calls=%d binds=%d closes=%d aborts=%d error=%v", ticketCalls, bindCalls, closeCalls, abortCalls, err)
		}
	})
}

type diagnosticGSSAPIClient struct {
	initCalls   int
	deleteCalls int
}

func (client *diagnosticGSSAPIClient) InitSecContext(string, []byte) ([]byte, bool, error) {
	client.initCalls++
	return []byte("synthetic-noncredential-token"), true, nil
}

func (client *diagnosticGSSAPIClient) InitSecContextWithOptions(target string, token []byte, _ []int) ([]byte, bool, error) {
	return client.InitSecContext(target, token)
}

func (*diagnosticGSSAPIClient) NegotiateSaslAuth([]byte, string) ([]byte, error) {
	return nil, errors.New("unexpected SASL negotiation in stalled fixture")
}

func (client *diagnosticGSSAPIClient) DeleteSecContext() error {
	client.deleteCalls++
	return nil
}

func TestDiagnosticLDAPBindCancellation(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		read     bool
		deadline bool
		tls      bool
	}{
		{name: "stalled-read", read: true},
		{name: "stalled-write"},
		{name: "read-deadline", read: true, deadline: true},
		{name: "tls-stalled-read", read: true, tls: true},
		{name: "tls-stalled-write", tls: true},
		{name: "tls-read-deadline", read: true, deadline: true, tls: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				client, peer := net.Pipe()
				defer func() {
					if closeErr := errors.Join(client.Close(), peer.Close()); closeErr != nil {
						t.Errorf("close bind fixture: %v", closeErr)
					}
				}()
				var conn *ldap.Conn
				readPeer := peer
				if test.tls {
					certificate, roots := diagnosticTLSCertificate(t)
					server := tls.Server(peer, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}})
					handshake := make(chan error, 1)
					go func() { handshake <- server.Handshake() }()
					var dialErr error
					conn, _, dialErr = dialDiagnosticLDAP(t.Context(), "ldaps://dc.example.test",
						&tls.Config{ServerName: "dc.example.test", MinVersion: tls.VersionTLS12, RootCAs: roots},
						diagnosticLDAPDialer(func(context.Context, string, string) (net.Conn, error) { return client, nil }))
					serverErr := <-handshake
					if dialErr != nil || serverErr != nil || conn == nil {
						t.Fatalf("bind TLS setup client=%v server=%v", dialErr, serverErr)
					}
					readPeer = server
				} else {
					conn = ldap.NewConn(client, false)
					conn.Start()
					conn.SetTimeout(2 * time.Second)
				}
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				cause := &os.PathError{Op: "cancel", Path: test.name, Err: os.ErrPermission}
				if test.deadline {
					var stop context.CancelFunc
					ctx, stop = context.WithDeadlineCause(ctx, time.Now().Add(time.Second), cause)
					defer stop()
				}
				var peerDone chan error
				entered := make(chan struct{})
				if test.read {
					peerDone = make(chan error, 1)
					go func() {
						var first [1]byte
						_, readErr := io.ReadFull(readPeer, first[:])
						close(entered)
						if readErr == nil {
							_, readErr = io.Copy(io.Discard, readPeer)
						}
						peerDone <- readErr
					}()
				}
				gssClient := &diagnosticGSSAPIClient{}
				result := make(chan error, 1)
				attemptCalls := 0
				started := time.Now()
				go func() {
					result <- runDiagnosticLDAPSession(ctx, conn, client, func() error {
						_, err := trySPNCandidates(ctx, []string{"ldap/one", "ldap/must-not-attempt"}, "bind phase", func(spn string) error {
							attemptCalls++
							return bindDiagnosticGSS(ctx, conn, gssClient, spn)
						})
						return err
					})
				}()
				if test.read {
					<-entered
				}
				synctest.Wait()
				if test.deadline {
					time.Sleep(time.Second)
				} else {
					cancel(cause)
				}
				err := <-result
				if peerDone != nil {
					if peerErr := <-peerDone; peerErr != nil && (!test.tls || !errors.Is(peerErr, io.ErrUnexpectedEOF)) {
						t.Errorf("bind peer: %v", peerErr)
					}
				}
				wantElapsed := time.Duration(0)
				sentinel := context.Canceled
				if test.deadline {
					wantElapsed, sentinel = time.Second, context.DeadlineExceeded
				}
				if !errors.Is(err, sentinel) || !errors.Is(err, cause) || attemptCalls != 1 ||
					gssClient.initCalls != 1 || gssClient.deleteCalls != 1 || time.Since(started) != wantElapsed {
					t.Fatalf("bind attempts=%d init=%d delete=%d elapsed=%v error=%v",
						attemptCalls, gssClient.initCalls, gssClient.deleteCalls, time.Since(started), err)
				}
			})
		})
	}
}

func TestFinishLDAPDiagnostic(t *testing.T) {
	t.Parallel()
	bindErr := errors.New("synthetic bind failure")
	closeErr := &net.OpError{
		Op:   "close",
		Net:  "tcp",
		Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 636},
		Err:  io.ErrUnexpectedEOF,
	}
	cleanupErr := &os.PathError{Op: "remove", Path: "synthetic-krb5.conf", Err: os.ErrPermission}
	for _, test := range []struct {
		name         string
		operationErr error
		closeErr     error
		cleanupErr   error
	}{
		{name: "success"},
		{name: "operation-failure", operationErr: bindErr},
		{name: "close-failure", closeErr: closeErr},
		{name: "operation-and-close-failures", operationErr: bindErr, closeErr: closeErr},
		{name: "wrapped-close-failure", closeErr: fmt.Errorf("transport: %w", closeErr)},
		{
			name:         "operation-close-and-temporary-cleanup-failures",
			operationErr: bindErr,
			closeErr:     closeErr,
			cleanupErr:   cleanupErr,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var events []string
			closeCalls := 0
			conn := diagnosticCloseFunc(func() error {
				closeCalls++
				events = append(events, "ldap-close")
				return test.closeErr
			})
			result := func() (resultErr error) {
				defer func() {
					events = append(events, "temporary-cleanup")
					resultErr = errors.Join(resultErr, test.cleanupErr)
				}()
				defer func() { resultErr = finishLDAPDiagnostic(conn, resultErr) }()
				events = append(events, "operation")
				return test.operationErr
			}()
			if closeCalls != 1 || !slices.Equal(events, []string{"operation", "ldap-close", "temporary-cleanup"}) {
				t.Fatalf("diagnostic cleanup retried or ran out of order: closes=%d events=%v", closeCalls, events)
			}
			wantFailure := test.operationErr != nil || test.closeErr != nil || test.cleanupErr != nil
			if (result != nil) != wantFailure {
				t.Fatalf("wrong diagnostic outcome: %v", result)
			}
			for _, cause := range []error{test.operationErr, test.closeErr, test.cleanupErr} {
				if cause != nil && !errors.Is(result, cause) {
					t.Fatalf("diagnostic lost cause %v: %v", cause, result)
				}
			}
			if test.closeErr != nil {
				cause, ok := errors.AsType[*net.OpError](result)
				if !ok || cause == nil || cause != closeErr || !errors.Is(result, io.ErrUnexpectedEOF) {
					t.Fatalf("diagnostic lost typed socket-close provenance: %v", result)
				}
				if want := "close protected LDAP diagnostic connection: " + test.closeErr.Error(); !strings.Contains(result.Error(), want) {
					t.Fatalf("diagnostic close failure lacks context: %v", result)
				}
			}
			if test.cleanupErr != nil {
				cause, ok := errors.AsType[*os.PathError](result)
				if !ok || cause == nil || cause != cleanupErr || !errors.Is(result, os.ErrPermission) {
					t.Fatalf("later temporary cleanup lost its typed cause: %v", result)
				}
			}
		})
	}
}

func TestValidateDiagnosticIdentity(t *testing.T) {
	t.Parallel()
	const kerberosError = "kerberos config missing: keytab and principal are required"
	for _, test := range []struct {
		name      string
		kerberos  *appconfig.KerberosConfig
		dnsDomain string
		wantError string
	}{
		{name: "missing-all", wantError: kerberosError},
		{name: "missing-kerberos", dnsDomain: "example.test", wantError: kerberosError},
		{name: "empty-kerberos", kerberos: &appconfig.KerberosConfig{}, dnsDomain: "example.test", wantError: kerberosError},
		{
			name: "missing-keytab", kerberos: &appconfig.KerberosConfig{Principal: "user@EXAMPLE.TEST"},
			dnsDomain: "example.test", wantError: kerberosError,
		},
		{
			name: "missing-principal", kerberos: &appconfig.KerberosConfig{Keytab: "fixture.keytab"},
			dnsDomain: "example.test", wantError: kerberosError,
		},
		{
			name: "kerberos-before-domain", kerberos: &appconfig.KerberosConfig{Keytab: "fixture.keytab"},
			wantError: kerberosError,
		},
		{
			name: "missing-domain", kerberos: &appconfig.KerberosConfig{Keytab: "fixture.keytab", Principal: "user@EXAMPLE.TEST"},
			wantError: "domain dns_domain is required",
		},
		{
			name: "complete", kerberos: &appconfig.KerberosConfig{Keytab: "fixture.keytab", Principal: "user@EXAMPLE.TEST"},
			dnsDomain: "example.test",
		},
		{
			name: "whitespace-unchanged", kerberos: &appconfig.KerberosConfig{Keytab: " ", Principal: "\t"},
			dnsDomain: " ",
		},
		{
			name: "binary-unchanged", kerberos: &appconfig.KerberosConfig{Keytab: "\x00\xff", Principal: "\x00\xfe"},
			dnsDomain: "\x00\xfd",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var original appconfig.KerberosConfig
			if test.kerberos != nil {
				original = *test.kerberos
			}
			err := validateDiagnosticIdentity(test.kerberos, test.dnsDomain)
			if test.kerberos != nil && *test.kerberos != original {
				t.Fatal("validation mutated Kerberos configuration")
			}
			if test.wantError == "" {
				if err != nil {
					t.Fatalf("previously accepted identity rejected: %v", err)
				}
				return
			}
			if err == nil || err.Error() != test.wantError {
				t.Fatalf("validation error=%v, want %q", err, test.wantError)
			}
		})
	}
}

func TestDiagnosticTargetRealm(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		spn    string
		domain string
		want   string
	}{
		{name: "empty"},
		{name: "empty-spn-fallback", domain: "example.test", want: "EXAMPLE.TEST"},
		{name: "bare-spn", spn: "ldap/dc.example.test", domain: "example.test", want: "EXAMPLE.TEST"},
		{name: "explicit-realm", spn: "ldap/dc@OTHER.TEST", domain: "example.test", want: "OTHER.TEST"},
		{name: "uppercase-realm", spn: "ldap/dc@Other.Test", want: "OTHER.TEST"},
		{name: "last-delimiter", spn: "ldap/dc@INNER@OUTER", want: "OUTER"},
		{name: "empty-realm-fallback", spn: "ldap/dc@INNER@", domain: "example.test", want: "EXAMPLE.TEST"},
		{name: "empty-service", spn: "@OTHER.TEST", want: "OTHER.TEST"},
		{name: "delimiter-only", spn: "@", domain: "example.test", want: "EXAMPLE.TEST"},
		{name: "instance", spn: "ldap/dc/instance@OTHER.TEST", want: "OTHER.TEST"},
		{name: "whitespace-realm", spn: "ldap/dc@ other.test ", want: " OTHER.TEST "},
		{name: "whitespace-fallback", spn: "ldap/dc@", domain: " example.test ", want: " EXAMPLE.TEST "},
		{name: "unicode", spn: "ldap/dc@r\u00e4lm", want: "R\u00c4LM"},
		{name: "invalid-utf8", spn: "ldap/dc@\x00r\xff", want: "\x00R\ufffd"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := diagnosticTargetRealm(test.spn, test.domain); got != test.want {
				t.Fatalf("target realm for (%q, %q)=%q, want %q", test.spn, test.domain, got, test.want)
			}
		})
	}
}

func TestSplitPrincipal(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name          string
		principal     string
		fallbackRealm string
		wantUsername  string
		wantRealm     string
	}{
		{name: "empty"},
		{name: "empty-with-fallback", fallbackRealm: "FALLBACK", wantRealm: "FALLBACK"},
		{name: "bare", principal: "machine$", fallbackRealm: "FALLBACK", wantUsername: "machine$", wantRealm: "FALLBACK"},
		{name: "explicit", principal: "machine$@EXAMPLE.TEST", wantUsername: "machine$", wantRealm: "EXAMPLE.TEST"},
		{
			name: "explicit-overrides-fallback", principal: "machine$@EXPLICIT", fallbackRealm: "FALLBACK",
			wantUsername: "machine$", wantRealm: "EXPLICIT",
		},
		{name: "empty-realm", principal: "machine$@", fallbackRealm: "FALLBACK", wantUsername: "machine$", wantRealm: "FALLBACK"},
		{name: "empty-name", principal: "@REALM", fallbackRealm: "FALLBACK", wantRealm: "REALM"},
		{name: "delimiter-only", principal: "@", fallbackRealm: "FALLBACK", wantRealm: "FALLBACK"},
		{name: "first-delimiter", principal: "user@REALM@TAIL", wantUsername: "user", wantRealm: "REALM@TAIL"},
		{name: "instance", principal: "host/server@REALM", wantUsername: "host/server", wantRealm: "REALM"},
		{name: "case-and-space", principal: " User @Realm ", wantUsername: " User ", wantRealm: "Realm "},
		{name: "exact-bytes", principal: "u\x00\xff@r\x00\xfe", wantUsername: "u\x00\xff", wantRealm: "r\x00\xfe"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			username, realm := splitPrincipal(test.principal, test.fallbackRealm)
			if username != test.wantUsername || realm != test.wantRealm {
				t.Fatalf(
					"splitPrincipal(%q, %q) = (%q, %q), want (%q, %q)",
					test.principal,
					test.fallbackRealm,
					username,
					realm,
					test.wantUsername,
					test.wantRealm,
				)
			}
		})
	}
}

func TestStripSPNRealm(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		spn  string
		want string
	}{
		{name: "empty"},
		{name: "bare", spn: "ldap/dc.example.test", want: "ldap/dc.example.test"},
		{name: "explicit", spn: "ldap/dc@REALM", want: "ldap/dc"},
		{name: "instance", spn: "ldap/dc/instance@REALM", want: "ldap/dc/instance"},
		{name: "last-delimiter", spn: "ldap/dc@INNER@OUTER", want: "ldap/dc@INNER"},
		{name: "empty-realm", spn: "ldap/dc@", want: "ldap/dc"},
		{name: "empty-service", spn: "@REALM"},
		{name: "exact-bytes", spn: "ldap/\x00\xff@r\xfe", want: "ldap/\x00\xff"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := stripSPNRealm(test.spn); got != test.want {
				t.Fatalf("stripSPNRealm(%q) = %q, want %q", test.spn, got, test.want)
			}
		})
	}
}
