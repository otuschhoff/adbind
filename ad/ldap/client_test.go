package ldap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/internal/testldap"
	"github.com/otuschhoff/adbind/ad/observe"
	ldapwire "github.com/otuschhoff/ldap/v3"
)

func page(cookie string) *ber.Packet {
	controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
	paging := ldapwire.NewControlPaging(2)
	paging.SetCookie([]byte(cookie))
	controls.AppendChild(paging.Encode())
	return controls
}

func fixtureClient(t *testing.T, handler testldap.Handler, configure func(*Options)) (*Client, *testldap.Fixture) {
	t.Helper()
	peer := testldap.New(t, handler)
	trust, err := NewTrustFromPEM(TrustPolicy{}, peer.CA)
	if err != nil {
		t.Fatal(err)
	}
	options := Options{Endpoint: "ldaps://dc.example.test:636", Trust: trust, Dialer: peer, PageSize: 2}
	if configure != nil {
		configure(&options)
	}
	client, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := client.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return client, peer
}

func query() *ldapwire.SearchRequest {
	return ldapwire.NewSearchRequest("DC=example,DC=test", ldapwire.ScopeWholeSubtree, ldapwire.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"mail"}, nil)
}

func TestConstructorValidationAndNoIO(t *testing.T) {
	peer := testldap.New(t, func(*ber.Packet) ([][]byte, error) { t.Error("constructor performed I/O"); return nil, nil })
	trust, err := NewTrustFromPEM(TrustPolicy{}, peer.CA)
	if err != nil {
		t.Fatal(err)
	}
	for _, options := range []Options{
		{},
		{Endpoint: "ldap://dc.example.test"},
		{Endpoint: "ldaps://user@dc.example.test", Trust: trust},
		{Endpoint: "ldaps://dc.example.test:0", Trust: trust},
		{Endpoint: "ldaps://dc.example.test", Trust: trust, Protection: "tls_gss_seal"},
		{Endpoint: "ldaps://dc.example.test", Trust: trust, MaxBytes: -1},
		{Endpoint: "ldaps://dc.example.test", Trust: trust, PageSize: 4097},
		{Endpoint: "ldaps://dc.example.test", Trust: trust, MaxEntries: 100001},
		{Endpoint: "ldap://dc.example.test", Protection: "gss_seal"},
	} {
		if _, constructorErr := New(options); constructorErr == nil {
			t.Fatal("invalid options accepted", options)
		}
	}
	if _, trustErr := New(Options{Endpoint: "ldaps://dc.example.test"}); !errors.Is(trustErr, ErrTrustRequired) {
		t.Fatalf("expected ErrTrustRequired when tls has no Trust, got %v", trustErr)
	}
	client, err := New(Options{Endpoint: "ldaps://dc.example.test", Trust: trust, Dialer: peer})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := client.Close(ctx); err != nil {
		t.Fatal("idle canceled cleanup failed", err)
	}
	if _, err := client.Search(t.Context(), query()); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestCompletePagingOwnedSnapshotsAndReuse(t *testing.T) {
	var calls atomic.Int32
	client, _ := fixtureClient(t, func(request *ber.Packet) ([][]byte, error) {
		id, err := testldap.RequestID(request)
		if err != nil {
			return nil, err
		}
		call := calls.Add(1)
		cookie := ""
		if call%2 == 1 {
			cookie = "next"
		}
		return [][]byte{testldap.Entry(id, "CN=mail,DC=example,DC=test", map[string][]string{"mail": {"alice@example.test"}}), testldap.Done(id, 0, page(cookie))}, nil
	}, nil)
	request := query()
	original := *request
	results, err := client.Search(t.Context(), request)
	if err != nil || len(results) != 2 {
		t.Fatal(results, err)
	}
	if !reflect.DeepEqual(*request, original) {
		t.Fatal("mutated caller query")
	}
	results[0].Attributes[0].Values[0][0] = 'x'
	next, err := client.Search(t.Context(), request)
	if err != nil || string(next[0].Attributes[0].Values[0]) != "alice@example.test" {
		t.Fatal("result snapshot aliases state", next, err)
	}
	if calls.Load() != 4 {
		t.Fatal("paging lost", calls.Load())
	}
}

func TestCompleteSearchRejectsPartialMalformedAndCapacity(t *testing.T) {
	for _, scenario := range []string{"missing-receipt", "repeated-cookie", "no-progress", "size-limit", "referral", "malformed", "too-many", "too-large", "nil-request"} {
		t.Run(scenario, func(t *testing.T) {
			var calls atomic.Int32
			client, _ := fixtureClient(t, func(request *ber.Packet) ([][]byte, error) {
				id, err := testldap.RequestID(request)
				if err != nil {
					return nil, err
				}
				calls.Add(1)
				entry := testldap.Entry(id, "CN=one,DC=example,DC=test", map[string][]string{"mail": {"one@example.test"}})
				switch scenario {
				case "missing-receipt":
					return [][]byte{entry, testldap.Done(id, 0, nil)}, nil
				case "repeated-cookie":
					return [][]byte{entry, testldap.Done(id, 0, page("same"))}, nil
				case "no-progress":
					return [][]byte{testldap.Done(id, 0, page("next"))}, nil
				case "size-limit":
					return [][]byte{entry, testldap.Done(id, 4, page(""))}, nil
				case "malformed":
					return [][]byte{{0x30, 0x03, 0x02, 0x01, 0x01}}, nil
				case "too-many":
					return [][]byte{entry, entry, entry, testldap.Done(id, 0, page(""))}, nil
				case "too-large":
					return [][]byte{testldap.Entry(id, "CN=large,DC=test", map[string][]string{"mail": {strings.Repeat("x", 2048)}}), testldap.Done(id, 0, page(""))}, nil
				case "referral":
					referral := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 19, nil, "reference")
					referral.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "ldap://foreign.test", "uri"))
					return [][]byte{testldap.Message(id, referral, nil), testldap.Done(id, 0, page(""))}, nil
				}
				return nil, nil
			}, func(options *Options) { options.MaxEntries = 2; options.MaxBytes = 1024 })
			request := query()
			if scenario == "nil-request" {
				request = nil
			}
			if entries, err := client.Search(t.Context(), request); entries != nil || err == nil {
				t.Fatal("partial false-success", entries, err)
			}
			if scenario == "repeated-cookie" && calls.Load() != 2 {
				t.Fatal("cookie progress not reached", calls.Load())
			}
		})
	}
}

func TestBaseObjectSearchRejectsPartialMalformedAndCapacity(t *testing.T) {
	for _, scenario := range []string{
		"size-limit", "admin-limit", "referral", "referral-result", "malformed", "multiple-entries",
		"byte-limit", "aggregate-byte-limit", "attribute-limit", "paging-progress", "duplicate-receipt", "malformed-receipt",
	} {
		t.Run(scenario, func(t *testing.T) {
			var calls atomic.Int32
			var exchanges []observe.ExchangeEvent
			var operations []observe.Event
			client, _ := fixtureClient(t, func(request *ber.Packet) ([][]byte, error) {
				id, err := testldap.RequestID(request)
				if err != nil {
					return nil, err
				}
				calls.Add(1)
				entry := testldap.Entry(id, "", map[string][]string{"defaultNamingContext": {"DC=example,DC=test"}})
				switch scenario {
				case "size-limit":
					return [][]byte{entry, testldap.Done(id, ldapwire.LDAPResultSizeLimitExceeded, nil)}, nil
				case "admin-limit":
					return [][]byte{entry, testldap.Done(id, ldapwire.LDAPResultAdminLimitExceeded, nil)}, nil
				case "referral-result":
					return [][]byte{entry, testldap.Done(id, ldapwire.LDAPResultReferral, nil)}, nil
				case "referral":
					referral := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 19, nil, "reference")
					referral.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "ldap://foreign.example.test", "uri"))
					return [][]byte{testldap.Message(id, referral, nil), testldap.Done(id, 0, nil)}, nil
				case "malformed":
					return [][]byte{{0x30, 0x03, 0x02, 0x01, 0x01}}, nil
				case "multiple-entries":
					return [][]byte{entry, entry, testldap.Done(id, 0, nil)}, nil
				case "byte-limit", "aggregate-byte-limit":
					size := 2048
					if scenario == "aggregate-byte-limit" {
						size = 600
					}
					return [][]byte{testldap.Entry(id, "", map[string][]string{"mail": {strings.Repeat("x", size)}}), testldap.Done(id, 0, nil)}, nil
				case "attribute-limit":
					attributes := make(map[string][]string)
					for i := range 129 {
						attributes[fmt.Sprint(i)] = []string{"x"}
					}
					return [][]byte{testldap.Entry(id, "", attributes), testldap.Done(id, 0, nil)}, nil
				case "paging-progress":
					return [][]byte{entry, testldap.Done(id, 0, page("next"))}, nil
				case "duplicate-receipt":
					controls := page("")
					controls.AppendChild(ldapwire.NewControlPaging(2).Encode())
					return [][]byte{entry, testldap.Done(id, 0, controls)}, nil
				case "malformed-receipt":
					controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
					controls.AppendChild(ldapwire.NewControlString(ldapwire.ControlTypePaging, false, "not BER").Encode())
					return [][]byte{entry, testldap.Done(id, 0, controls)}, nil
				}
				return nil, nil
			}, func(options *Options) {
				options.MaxBytes = 1024
				if scenario == "attribute-limit" {
					options.MaxBytes = defaultMaxBytes
				}
				options.Hooks = observe.Hooks{
					Exchange: func(_ context.Context, event observe.ExchangeEvent) { exchanges = append(exchanges, event) },
					Observe:  func(_ context.Context, event observe.Event) { operations = append(operations, event) },
				}
			})
			request := query()
			request.BaseDN, request.Scope = "", ldapwire.ScopeBaseObject
			rows, err := client.Search(t.Context(), request)
			if rows != nil || err == nil || calls.Load() != 1 {
				t.Fatal("invalid base result accepted or retried", rows, err, calls.Load())
			}
			if scenario == "multiple-entries" || scenario == "paging-progress" {
				if len(exchanges) != 2 || exchanges[1].Outcome != observe.Success || exchanges[1].Server != "dc.example.test:636" ||
					exchanges[1].Address == "" || len(operations) != 1 || operations[0].Outcome != observe.Failed {
					t.Fatal("completed base exchange conflated with validation or attribution lost", exchanges, operations)
				}
				if scenario == "aggregate-byte-limit" && (len(exchanges) != 2 || exchanges[1].Outcome != observe.Failed) {
					t.Fatal("early retained-memory rejection fabricated a complete reply", exchanges)
				}
			}
			switch scenario {
			case "size-limit":
				if !ldapwire.IsErrorWithCode(err, ldapwire.LDAPResultSizeLimitExceeded) {
					t.Fatal("size-limit result code lost", err)
				}
			case "referral-result":
				if !ldapwire.IsErrorWithCode(err, ldapwire.LDAPResultReferral) {
					t.Fatal("referral result code lost", err)
				}
			case "admin-limit", "byte-limit", "aggregate-byte-limit", "attribute-limit":
				if !errors.Is(err, ErrCapacity) {
					t.Fatal("capacity cause lost", err)
				}
			case "multiple-entries", "paging-progress":
				if !errors.Is(err, ErrMalformed) {
					t.Fatal("impossible base response not malformed", err)
				}
			}
		})
	}
}

func TestStrictPagingReceiptErrorsAndWireDiagnostics(t *testing.T) {
	for _, scope := range []int{ldapwire.ScopeSingleLevel, ldapwire.ScopeWholeSubtree} {
		for _, scenario := range []string{"missing", "duplicate", "malformed", "oversized-page", "oversized-cookie"} {
			t.Run(fmt.Sprintf("%d/%s", scope, scenario), func(t *testing.T) {
				var calls atomic.Int32
				var exchanges []observe.ExchangeEvent
				var operations []observe.Event
				client, _ := fixtureClient(t, func(request *ber.Packet) ([][]byte, error) {
					id, err := testldap.RequestID(request)
					if err != nil {
						return nil, err
					}
					calls.Add(1)
					entry := testldap.Entry(id, "CN=alice,DC=example,DC=test", map[string][]string{"mail": {"alice@example.test"}})
					controls := page("")
					switch scenario {
					case "missing":
						controls = nil
					case "duplicate":
						controls.AppendChild(ldapwire.NewControlPaging(2).Encode())
					case "malformed":
						controls = ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
						controls.AppendChild(ldapwire.NewControlString(ldapwire.ControlTypePaging, false, "not BER").Encode())
					case "oversized-page":
						return [][]byte{entry, entry, entry, testldap.Done(id, 0, controls)}, nil
					case "oversized-cookie":
						controls = page(strings.Repeat("x", 4097))
					}
					return [][]byte{entry, testldap.Done(id, 0, controls)}, nil
				}, func(options *Options) {
					options.Hooks = observe.Hooks{
						Exchange: func(_ context.Context, event observe.ExchangeEvent) { exchanges = append(exchanges, event) },
						Observe:  func(_ context.Context, event observe.Event) { operations = append(operations, event) },
					}
				})
				request := query()
				request.Scope = scope
				rows, err := client.Search(t.Context(), request)
				if rows != nil || err == nil || calls.Load() != 1 {
					t.Fatal("invalid receipt accepted or replayed", rows, err, calls.Load())
				}
				label := strings.ReplaceAll(scenario, "-", " ")
				switch scenario {
				case "missing":
					label = "omitted paging receipt"
				case "oversized-cookie":
					label = "oversized paging cookie"
				}
				if !strings.Contains(err.Error(), label) {
					t.Fatal("paging error category lost", scenario, err)
				}
				if len(exchanges) != 2 || exchanges[1].Server != "dc.example.test:636" || exchanges[1].Address == "" ||
					len(operations) != 1 || operations[0].Outcome != observe.Failed {
					t.Fatal("failed search diagnostics or peer attribution lost", exchanges, operations)
				}
				if (scenario == "missing" || scenario == "oversized-page") && exchanges[1].Outcome != observe.Success {
					t.Fatal("completed wire exchange conflated with search validation", exchanges)
				}
			})
		}
	}
}

func TestBaseObjectCancellationDeadlineAndSessionRecovery(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		t.Run(fmt.Sprint(deadline), func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			client, _ := fixtureClient(t, func(request *ber.Packet) ([][]byte, error) {
				id, err := testldap.RequestID(request)
				if err != nil {
					return nil, err
				}
				if calls.Add(1) == 1 {
					close(entered)
					<-release
				}
				return [][]byte{testldap.Entry(id, "", nil), testldap.Done(id, 0, nil)}, nil
			}, func(options *Options) { options.MaxEntries = 1 })
			ctx, cancel := context.WithCancel(t.Context())
			if deadline {
				cancel()
				ctx, cancel = context.WithTimeout(t.Context(), time.Second)
			}
			defer cancel()
			request := query()
			request.Scope, request.BaseDN = ldapwire.ScopeBaseObject, ""
			done := make(chan error, 1)
			go func() { _, err := client.Search(ctx, request); done <- err }()
			select {
			case <-entered:
			case err := <-done:
				close(release)
				t.Fatal("base read did not reach protected peer", err)
			}
			if !deadline {
				cancel()
			}
			err := <-done
			close(release)
			want := context.Canceled
			if deadline {
				want = context.DeadlineExceeded
			}
			if !errors.Is(err, want) {
				t.Fatal("base read cancellation/deadline lost", err)
			}
			if rows, err := client.Search(t.Context(), request); err != nil || len(rows) != 1 || calls.Load() != 2 {
				t.Fatal("failed base read prevented subsequent protected session", rows, err, calls.Load())
			}
		})
	}
}

func TestCancellationDoesNotCloseQueuedRequestSession(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	client, _ := fixtureClient(t, func(request *ber.Packet) ([][]byte, error) {
		id, err := testldap.RequestID(request)
		if err != nil {
			return nil, err
		}
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return [][]byte{testldap.Done(id, 0, page(""))}, nil
	}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { _, err := client.Search(ctx, query()); first <- err }()
	select {
	case <-entered:
	case err := <-first:
		close(release)
		t.Fatal("request did not reach protected peer", err)
	}
	go func() { _, err := client.Search(t.Context(), query()); second <- err }()
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		close(release)
		t.Fatal(err)
	}
	close(release)
	if err := <-second; err != nil {
		t.Fatal("cancellation closed another request", err)
	}
}

func TestCloseCancelsActiveAndQueuedWork(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	client, _ := fixtureClient(t, func(*ber.Packet) ([][]byte, error) { once.Do(func() { close(entered) }); <-release; return nil, nil }, nil)
	done := make(chan error, 1)
	go func() { _, err := client.Search(t.Context(), query()); done <- err }()
	select {
	case <-entered:
	case err := <-done:
		close(release)
		t.Fatal("request did not reach protected peer", err)
	}
	cleanup, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err := client.Close(cleanup)
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal("canceled search false-success", err)
	}
	if err := client.Close(cleanup); err != nil {
		t.Fatal(err)
	}
}

type refusingDialer struct{ calls atomic.Int32 }

func (dialer *refusingDialer) DialContext(_ context.Context, network, _ string) (net.Conn, error) {
	dialer.calls.Add(1)
	return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("synthetic transport outage")}
}

func TestTransportFailureAndWrongHostAreNotNotFound(t *testing.T) {
	client, _ := fixtureClient(t, func(*ber.Packet) ([][]byte, error) { return nil, nil }, func(options *Options) { options.Endpoint = "ldaps://wrong.example.test" })
	if entries, err := client.Search(t.Context(), query()); entries != nil || !errors.Is(err, ErrProtection) {
		t.Fatal("wrong-host TLS accepted", entries, err)
	}
	dialer := &refusingDialer{}
	unavailable, _ := fixtureClient(t, func(*ber.Packet) ([][]byte, error) { return nil, nil }, func(options *Options) { options.Dialer = dialer })
	if entries, err := unavailable.Search(t.Context(), query()); entries != nil || err == nil || dialer.calls.Load() != 1 {
		t.Fatal("read replay or hidden outage", entries, err)
	}
}

func TestCloseReportsIncompleteDiagnosticDrainAndCanFinish(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	client, _ := fixtureClient(t, func(request *ber.Packet) ([][]byte, error) {
		id, err := testldap.RequestID(request)
		if err != nil {
			return nil, err
		}
		return [][]byte{testldap.Done(id, 0, page(""))}, nil
	}, func(options *Options) {
		options.Hooks = observe.Hooks{Observe: func(_ context.Context, event observe.Event) {
			if event.Operation != "ldap_search" || event.Outcome != observe.Success {
				t.Error("unexpected diagnostics", event)
			}
			close(entered)
			<-release
		}}
	})
	done := make(chan error, 1)
	go func() { _, err := client.Search(t.Context(), query()); done <- err }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal("search did not complete", err)
	}
	cleanup, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := client.Close(cleanup); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("incomplete diagnostic drain hidden", err)
	}
	if _, err := client.Search(t.Context(), query()); !errors.Is(err, ErrClosed) {
		t.Fatal("cleanup failed to stop admission", err)
	}
	unblock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := client.Close(t.Context()); err != nil {
		t.Fatal("repeated cleanup did not drain", err)
	}
}
