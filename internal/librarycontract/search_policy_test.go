package librarycontract

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/kerberos"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/ldap/v3"
)

const domainScopeControl = "1.2.840.113556.1.4.1339"

func scopedADFixture(t *testing.T, protection string, handler func(*ber.Packet) []byte, hooks observe.Hooks) (*adclient.Client, *ldaptest.Machine) {
	t.Helper()
	return scopedADFixtureWithPartialDNS(t, protection, handler, hooks, true)
}

func scopedADFixtureWithPartialDNS(t *testing.T, protection string, handler func(*ber.Packet) []byte, hooks observe.Hooks, partial bool) (*adclient.Client, *ldaptest.Machine) {
	t.Helper()
	legacy, machine := combinedFixtureSearch(t, "DC=example,DC=test", "dc.example.test", handler)
	resolver, ok := legacy.Discovery.Resolver.(combinedResolver)
	if !ok {
		t.Fatal("unexpected fixture resolver")
	}
	server := combinedDNSReplies(t, func() combinedResolver { return resolver }, partial)
	bootstrap, err := netip.ParseAddrPort(server)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := adclient.NewAD(adclient.ADOptions{
		DNS: addns.Options{
			Domain: "example.test", RecursionProbeZone: "external.test", Bootstrap: []netip.AddrPort{bootstrap},
			BootstrapMethods: []addns.BootstrapMethod{addns.BootstrapExplicit}, MinSpacing: time.Nanosecond,
			DNS: dns.Options{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != server && address != "127.0.0.1:53" {
					return nil, errors.New("synthetic unqualified DNS endpoint")
				}
				return (&net.Dialer{}).DialContext(ctx, network, server)
			}},
		},
		Credentials: kerberos.Options{Source: kerberos.SourceKeytab, Keytab: legacy.Keytab, Principal: legacy.Principal, Realm: legacy.Realm},
		Trust:       legacy.Trust, Protection: protection, Hooks: hooks,
	})
	if err != nil {
		t.Fatal(err)
	}
	cleanupCombined(t, owner.Close)
	return owner, machine
}

func policyRequest(t *testing.T, request *ber.Packet) (int64, bool, *ldap.ControlPaging) {
	t.Helper()
	id, err := ldapRequestID(request)
	if err != nil {
		t.Error(err)
		return 0, false, nil
	}
	if len(request.Children) != 3 {
		return id, false, nil
	}
	scoped := false
	var page *ldap.ControlPaging
	for _, packet := range request.Children[2].Children {
		control, err := ldap.DecodeControl(packet)
		if err != nil {
			t.Error(err)
			continue
		}
		if control.GetControlType() == domainScopeControl {
			if scoped || len(packet.Children) != 2 || packet.Children[1].Tag != ber.TagBoolean || packet.Children[1].Value != true {
				t.Error("domain scope not unique, critical and value-less")
			}
			scoped = true
		}
		if paging, ok := control.(*ldap.ControlPaging); ok {
			page = paging
		}
	}
	return id, scoped, page
}

func policyDone(id int64, cookie string) []byte {
	controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
	page := ldap.NewControlPaging(0)
	page.SetCookie([]byte(cookie))
	controls.AppendChild(page.Encode())
	return ldapDone(id, 0, controls)
}

func policyEntry(id int64, name string) []byte {
	return ldapEntry(id, "CN="+name+",DC=example,DC=test", map[string][]string{
		"objectClass": {"top", "person", "user"}, "sAMAccountName": {"primary"},
		"proxyAddresses": {"smtp:alias@example.test", "SMTP:Primary@example.test"},
	})
}

func TestSDKSingleNamingContextCanonicalPagingAndConcurrentReuse(t *testing.T) {
	t.Parallel()
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			var searches, scopedSearches atomic.Int32
			var exchangeMu sync.Mutex
			var exchanges []observe.ExchangeEvent
			owner, machine := scopedADFixture(t, protection, func(request *ber.Packet) []byte {
				id, scoped, page := policyRequest(t, request)
				searches.Add(1)
				ordinary := strings.Contains(string(request.Bytes()), "ordinary")
				if scoped == ordinary {
					t.Error("per-search policy leaked or was omitted")
				}
				if scoped {
					scopedSearches.Add(1)
				}
				base := request.Children[1].Children[1].Value == int64(ldap.ScopeBaseObject)
				if base {
					if page != nil {
						t.Error("base object requested paging")
					}
					return append(policyEntry(id, "primary"), ldapDone(id, 0, nil)...)
				}
				if page == nil {
					t.Error("scoped subtree lost SDK paging")
					return ldapDone(id, ldap.LDAPResultProtocolError, nil)
				}
				if len(page.Cookie) == 0 {
					return append(policyEntry(id, "primary"), policyDone(id, "next")...)
				}
				if string(page.Cookie) != "next" {
					t.Error("paging cookie progression changed")
				}
				return policyDone(id, "")
			}, observe.Hooks{Exchange: func(_ context.Context, event observe.ExchangeEvent) {
				if event.Protocol == "ldap" {
					exchangeMu.Lock()
					defer exchangeMu.Unlock()
					exchanges = append(exchanges, event)
				}
			}})
			view := owner.WithSearchOptions(adclient.SearchOptions{SingleNamingContext: true})
			user, err := view.Users().FindBySAM(t.Context(), "primary")
			if err != nil {
				t.Fatal("scoped RootDSE/canonical subtree sequence", err)
			}
			if mail, err := user.CanonicalMail(); err != nil || mail != "Primary@example.test" {
				t.Fatal(mail, err)
			}
			request := ldap.NewSearchRequest("DC=example,DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
				2, 0, false, "(cn=primary)", []string{"mail"}, []ldap.Control{
					ldap.NewControlManageDsaIT(false), ldap.NewControlString(domainScopeControl, true, ""),
				})
			expected := *request
			expected.Attributes = []string{"mail"}
			expected.Controls = []ldap.Control{ldap.NewControlManageDsaIT(false), ldap.NewControlString(domainScopeControl, true, "")}
			if rows, err := owner.SearchWithOptions(t.Context(), request, adclient.SearchOptions{SingleNamingContext: true}); err != nil || len(rows) != 1 {
				t.Fatal("explicit scoped raw search", rows, err)
			}
			if !reflect.DeepEqual(*request, expected) {
				t.Fatal("caller request/control objects changed")
			}
			base := *request
			base.Scope, base.BaseDN = ldap.ScopeBaseObject, "CN=primary,DC=example,DC=test"
			if rows, err := view.Search(t.Context(), &base); err != nil || len(rows) != 1 {
				t.Fatal("scoped ordinary base read", rows, err)
			}
			var workers sync.WaitGroup
			for index := range 12 {
				workers.Add(1)
				go func() {
					defer workers.Done()
					query := ldap.NewSearchRequest("DC=example,DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
						2, 0, false, "(cn=primary)", []string{"mail"}, nil)
					var rows []adclient.Entry
					var err error
					if index%2 == 0 {
						rows, err = view.Search(t.Context(), query)
					} else {
						query.Filter = "(cn=ordinary)"
						rows, err = owner.Search(t.Context(), query)
					}
					if err != nil || len(rows) != 1 {
						t.Error("concurrent isolated search failed", rows, err)
					}
				}()
			}
			workers.Wait()
			if searches.Load() != 29 || scopedSearches.Load() != 17 ||
				protection == "tls" && machine.TLSMachines.Load() != 1 || protection == "gss_seal" && machine.SealMachines.Load() != 1 {
				t.Fatal("paged work or protected session reuse lost", searches.Load(), scopedSearches.Load())
			}
			exchangeMu.Lock()
			defer exchangeMu.Unlock()
			connects := 0
			for _, event := range exchanges {
				if event.Request == "connect" {
					connects++
				}
				if event.Outcome != observe.Success || event.Server == "" || event.Address == "" {
					t.Fatal("protected exchange attribution lost", event)
				}
			}
			if connects != 1 {
				t.Fatal("scoped view created a competing LDAP owner", connects)
			}
		})
	}
}

func TestSDKSingleNamingContextRefusalsAndCompleteness(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{
		"default-referral", "scoped-referral", "critical-refused", "server-refusal",
		"missing-receipt", "duplicate-receipt", "malformed-receipt", "oversized-page", "cookie-repeat", "no-progress",
		"entry-limit", "size-limit", "ambiguous", "missing",
	} {
		t.Run(scenario, func(t *testing.T) {
			var calls atomic.Int32
			var exchanges []observe.ExchangeEvent
			var operations []observe.Event
			owner, _ := scopedADFixture(t, "tls", func(request *ber.Packet) []byte {
				id, scoped, page := policyRequest(t, request)
				calls.Add(1)
				if scoped != (scenario != "default-referral") || page == nil {
					t.Error("scoped request lost critical control or SDK paging")
				}
				switch scenario {
				case "default-referral", "scoped-referral":
					referral := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultReference, nil, "reference")
					referral.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "ldap://foreign.example.test/private", "uri"))
					return append(ldapMessage(id, referral, nil), policyDone(id, "")...)
				case "critical-refused":
					return ldapDone(id, ldap.LDAPResultUnavailableCriticalExtension, nil)
				case "server-refusal":
					return ldapDone(id, ldap.LDAPResultUnwillingToPerform, nil)
				case "size-limit":
					return append(policyEntry(id, "partial"), ldapDone(id, ldap.LDAPResultSizeLimitExceeded, nil)...)
				case "missing-receipt":
					return append(policyEntry(id, "primary"), ldapDone(id, 0, nil)...)
				case "duplicate-receipt":
					controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
					controls.AppendChild(ldap.NewControlPaging(0).Encode())
					controls.AppendChild(ldap.NewControlPaging(0).Encode())
					return ldapDone(id, 0, controls)
				case "malformed-receipt":
					controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
					controls.AppendChild(ldap.NewControlString(ldap.ControlTypePaging, false, "not BER").Encode())
					return ldapDone(id, 0, controls)
				case "oversized-page":
					var body []byte
					for range int(page.PagingSize) + 1 {
						body = append(body, policyEntry(id, "primary")...)
					}
					return append(body, policyDone(id, "")...)
				case "cookie-repeat":
					return append(policyEntry(id, "primary"), policyDone(id, "repeat")...)
				case "no-progress":
					return policyDone(id, "next")
				case "entry-limit":
					return append(append(policyEntry(id, "one"), policyEntry(id, "two")...), policyDone(id, "")...)
				case "ambiguous":
					return append(append(policyEntry(id, "one"), policyEntry(id, "two")...), policyDone(id, "")...)
				default:
					return policyDone(id, "")
				}
			}, observe.Hooks{
				Exchange: func(_ context.Context, event observe.ExchangeEvent) {
					if event.Protocol == "ldap" && event.Request == "search" {
						exchanges = append(exchanges, event)
					}
				},
				Observe: func(_ context.Context, event observe.Event) { operations = append(operations, event) },
			})
			view := owner.WithSearchOptions(adclient.SearchOptions{SingleNamingContext: true})
			var err error
			if scenario == "ambiguous" || scenario == "missing" {
				_, err = view.Users().FindBySAM(t.Context(), "primary")
			} else {
				request := ldap.NewSearchRequest("DC=example,DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
					0, 0, false, "(cn=primary)", []string{"mail"}, nil)
				if scenario == "entry-limit" {
					request.SizeLimit = 1
				}
				var rows []adclient.Entry
				rows, err = owner.SearchWithOptions(t.Context(), request, adclient.SearchOptions{SingleNamingContext: scenario != "default-referral"})
				if rows != nil {
					t.Fatal("partial result escaped", len(rows))
				}
			}
			if err == nil {
				t.Fatal("refusal or incomplete search became success")
			}
			wantCalls := int32(1)
			switch scenario {
			case "default-referral", "scoped-referral":
				if !errors.Is(err, adclient.ErrReferralRejected) || !ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) ||
					strings.Contains(err.Error(), "foreign") || strings.Contains(err.Error(), "/private") {
					t.Fatal("SDK referral classification/redaction lost", err)
				}
			case "critical-refused":
				if !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailableCriticalExtension) || errors.Is(err, adclient.ErrReferralRejected) {
					t.Fatal("server critical-control result lost", err)
				}
			case "server-refusal":
				if !ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) || errors.Is(err, adclient.ErrReferralRejected) {
					t.Fatal("server refusal conflated with SDK rejection", err)
				}
			case "size-limit":
				if !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
					t.Fatal("server size limit lost", err)
				}
			case "entry-limit":
				if !errors.Is(err, adldap.ErrCapacity) {
					t.Fatal("capacity cause lost", err)
				}
			case "ambiguous":
				if !errors.Is(err, directory.ErrAmbiguous) {
					t.Fatal("unique-result semantics lost", err)
				}
			case "missing":
				if !errors.Is(err, directory.ErrNotFound) {
					t.Fatal("naming-context absence lost", err)
				}
			case "cookie-repeat":
				wantCalls = 2
			}
			if calls.Load() != wantCalls {
				t.Fatal("failed search replayed without control or cookie progression lost", calls.Load())
			}
			if scenario == "missing-receipt" || scenario == "cookie-repeat" || scenario == "no-progress" || scenario == "oversized-page" {
				for _, event := range exchanges {
					if event.Outcome != observe.Success || event.Server == "" || event.Address == "" {
						t.Fatal("completed wire exchange conflated with validation", event)
					}
				}
				if len(operations) == 0 || operations[len(operations)-1].Outcome != observe.Failed {
					t.Fatal("failed complete result diagnostics lost", operations)
				}
			}
		})
	}
}

func TestSDKSingleNamingContextCancellationDeadlineAndRecovery(t *testing.T) {
	t.Parallel()
	for _, deadline := range []bool{false, true} {
		name := "cancellation"
		if deadline {
			name = "deadline"
		}
		t.Run(name, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			var calls atomic.Int32
			owner, _ := scopedADFixture(t, "gss_seal", func(request *ber.Packet) []byte {
				id, scoped, page := policyRequest(t, request)
				if !scoped || page == nil {
					t.Error("cancellable operation lost its critical scope or paging")
				}
				if calls.Add(1) == 1 {
					close(entered)
					<-release
				}
				return append(policyEntry(id, "primary"), policyDone(id, "")...)
			}, observe.Hooks{})
			t.Cleanup(func() { once.Do(func() { close(release) }) })
			view := owner.WithSearchOptions(adclient.SearchOptions{SingleNamingContext: true})
			ctx, cancel := context.WithCancel(t.Context())
			if deadline {
				cancel()
				// Allow enough headroom on slower Windows CI runners for the
				// initial Kerberos + GSS-Seal bind to reach the blocked peer
				// before the caller deadline expires.
				ctx, cancel = context.WithTimeout(t.Context(), 3*time.Second)
			}
			defer cancel()
			request := ldap.NewSearchRequest("DC=example,DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
				2, 0, false, "(cn=primary)", []string{"mail"}, nil)
			done := make(chan error, 1)
			go func() {
				rows, err := view.Search(ctx, request)
				if rows != nil {
					t.Error("canceled scoped search returned partial entries")
				}
				done <- err
			}()
			select {
			case <-entered:
			case err := <-done:
				t.Fatal("cancellable scoped search did not reach protected peer", err)
			}
			if !deadline {
				cancel()
			}
			err := <-done
			once.Do(func() { close(release) })
			want := context.Canceled
			if deadline {
				want = context.DeadlineExceeded
			}
			if !errors.Is(err, want) {
				t.Fatal("scoped operation lost caller cancellation/deadline", err)
			}
			if calls.Load() != 1 {
				t.Fatal("canceled search replayed", calls.Load())
			}
			if !deadline {
				if rows, err := view.Search(t.Context(), request); err != nil || len(rows) != 1 || calls.Load() != 2 {
					t.Fatal("scoped cancellation recovery failed", len(rows), err, calls.Load())
				}
			}
			if err := owner.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err := view.Search(t.Context(), request); !errors.Is(err, adclient.ErrClosed) {
				t.Fatal("borrowed view bypassed owner lifecycle", err)
			}
		})
	}
}
