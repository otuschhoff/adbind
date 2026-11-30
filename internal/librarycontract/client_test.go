package librarycontract

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/compat/testldap"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/kerberos"
	kdcdiscovery "github.com/otuschhoff/adbind/ad/kerberos/discovery"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

func cleanupCombined(t *testing.T, shutdown func(context.Context) error) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
}

type combinedResolver struct {
	ldapPort, kdcPort uint16
	host              string
}

func (resolver combinedResolver) LookupSRV(_ context.Context, name string) (string, []*net.SRV, error) {
	port := resolver.ldapPort
	if strings.HasPrefix(name, "_kerberos.") {
		port = resolver.kdcPort
	}
	return "", []*net.SRV{{Target: resolver.hostname() + ".", Port: port}}, nil
}

func (resolver combinedResolver) hostname() string {
	if resolver.host == "" {
		return "dc.example.test"
	}
	return resolver.host
}

func (combinedResolver) LookupHost(context.Context, string) ([]string, error) {
	return []string{"127.0.0.1"}, nil
}

func portNumber(t *testing.T, address string) uint16 {
	t.Helper()
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	return uint16(number)
}

func combinedFixture(t *testing.T) (adclient.KeytabOptions, *ldaptest.Machine) {
	t.Helper()
	return combinedFixtureMetadata(t, "DC=example,DC=test")
}

func combinedFixtureMetadata(t *testing.T, namingContext string) (adclient.KeytabOptions, *ldaptest.Machine) {
	t.Helper()
	return combinedFixtureHost(t, namingContext, "dc.example.test")
}

func combinedFixtureHost(t *testing.T, namingContext, host string) (adclient.KeytabOptions, *ldaptest.Machine) {
	return combinedFixtureSearch(t, namingContext, host, nil)
}

func combinedFixtureSearch(t *testing.T, namingContext, host string, handler func(*ber.Packet) []byte) (adclient.KeytabOptions, *ldaptest.Machine) {
	t.Helper()
	kt := keytab.New()
	if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", "synthetic combined credential", time.Now(), 1, 18); err != nil {
		t.Fatal(err)
	}
	body, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "machine.keytab")
	if writeErr := os.WriteFile(path, body, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	clear(body)
	machine := ldaptest.StartMachineHost(nil, t, kt, host, func(request *ber.Packet, principal string) []byte {
		if request.Children[1].Tag != ldap.ApplicationSearchRequest {
			return nil
		}
		if principal == "" {
			t.Error("combined query was not authenticated")
		}
		id, requestErr := testldap.RequestID(request)
		if requestErr != nil {
			t.Error(requestErr)
			return nil
		}
		query := request.Children[1]
		controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
		controls.AppendChild(ldap.NewControlPaging(0).Encode())
		done := testldap.Done(id, 0, controls)
		if query.Children[0].Data.Len() == 0 {
			if query.Children[1].Value != int64(ldap.ScopeBaseObject) {
				t.Error("RootDSE did not use base-object scope")
			}
			checkRootDSEControls(t, request)
			return append(testldap.Entry(id, "", map[string][]string{"defaultNamingContext": {namingContext}}), testldap.Done(id, 0, nil)...)
		}

		if handler != nil {
			return handler(request)
		}
		if query.Children[0].Data.String() != "DC=example,DC=test" {
			t.Error("query escaped explicit directory scope")
		}
		attributes := query.Children[7].Children
		if len(attributes) != 1 && len(attributes) != 6 {
			t.Error("unexpected combined projection")
		}
		filter := query.Children[6]
		group := false
		if filter.Tag == 0 && len(filter.Children) == 2 {
			group = true
			filter = filter.Children[1]
		} else if filter.Tag == 0 && len(filter.Children) == 3 {
			filter = filter.Children[2]
		}
		if filter.Tag != 3 || len(filter.Children) != 2 || filter.Children[0].Data.String() != "sAMAccountName" {
			t.Error("unsafe combined selector")
			return testldap.Done(id, 2, controls)
		}
		account := filter.Children[1].Data.String()
		values := []string{"alice@example.test"}
		data := map[string][]string{"objectClass": {"top", "person", "user"}, "sAMAccountName": {account}}
		if group {
			data["objectClass"] = []string{"top", "group"}
		}
		switch account {
		case "missing":
			return done
		case "missingmail":
			return append(testldap.Entry(id, "CN=alice,DC=example,DC=test", data), done...)
		case "multimail":
			values = []string{"one@example.test", "two@example.test"}
		case "injection":
			values = []string{"alice@example.test\r\nBcc: other@example.test"}
		case "display":
			values = []string{"Alice <alice@example.test>"}
		case "primary":
			data["proxyAddresses"] = []string{"smtp:alias@example.test", "SMTP:Primary@example.test", "X500:/o=example"}
		case "multiprimary":
			data["proxyAddresses"] = []string{"SMTP:one@example.test", "SMTP:two@example.test"}
		case "badproxy":
			data["proxyAddresses"] = []string{"SMTP:bad\r\n@example.test"}
		case "rangedproxy":
			data["proxyAddresses;range=0-1499"] = []string{"SMTP:primary@example.test"}
		case "outage":
			return append(testldap.Entry(id, "CN=partial,DC=example,DC=test", map[string][]string{"mail": values}), testldap.Done(id, 52, controls)...)
		}
		data["mail"] = values
		entry := testldap.Entry(id, "CN=alice,DC=example,DC=test", data)
		if account == "duplicate" {
			entry = append(entry, testldap.Entry(id, "CN=other,DC=example,DC=test", map[string][]string{"mail": values})...)
		}
		return append(entry, done...)
	})
	address, err := url.Parse(machine.URL)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := adclient.NewTrustFromPEM(adclient.TrustPolicy{}, machine.CAPEM)
	if err != nil {
		t.Fatal(err)
	}
	return adclient.KeytabOptions{
		Discovery: adclient.DiscoveryOptions{Domain: "example.test", Resolver: combinedResolver{ldapPort: portNumber(t, address.Host), kdcPort: portNumber(t, machine.KDC), host: host}},
		Realm:     "EXAMPLE.TEST", Principal: "MACHINE$@EXAMPLE.TEST", Keytab: path, Trust: trust,
	}, machine
}

func readRecipient(ctx context.Context, owner *adclient.Client, account string) (string, error) {
	selector, err := directory.UserBySAM(account)
	if err != nil {
		return "", err
	}
	entry, err := owner.FindUnique(ctx, selector, []string{"mail"})
	if err != nil {
		return "", err
	}
	return directory.SingleValue(entry, "mail")
}

func TestSDKCombinedOwnedAndBorrowedReads(t *testing.T) {
	t.Parallel()
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			options, machine := combinedFixture(t)
			options.Protection = protection
			owner, err := adclient.NewKeytab(options)
			if err != nil {
				t.Fatal(err)
			}
			cleanupCombined(t, owner.Close)
			for _, account := range []string{"alice", "a*)(mail=*)"} {
				if value, readErr := readRecipient(t.Context(), owner, account); readErr != nil || value != "alice@example.test" {
					t.Fatal(account, value, readErr)
				}
			}
			for _, scenario := range []struct {
				name string
				want error
			}{
				{"missing", directory.ErrNotFound}, {"duplicate", directory.ErrAmbiguous}, {"missingmail", directory.ErrMissingAttribute}, {"multimail", directory.ErrAmbiguousAttribute},
			} {
				if _, readErr := readRecipient(t.Context(), owner, scenario.name); !errors.Is(readErr, scenario.want) {
					t.Fatal(scenario.name, readErr)
				}
			}
			if _, readErr := readRecipient(t.Context(), owner, "outage"); !ldap.IsErrorWithCode(readErr, ldap.LDAPResultUnavailable) || errors.Is(readErr, directory.ErrNotFound) {
				t.Fatal("partial outage became success/not-found", readErr)
			}
			if closeErr := owner.Close(t.Context()); closeErr != nil {
				t.Fatal(closeErr)
			}
			if protection == "tls" && machine.TLSMachines.Load() != 1 || protection == "gss_seal" && machine.SealMachines.Load() != 1 {
				t.Fatal("session was not authenticated/reused")
			}

			locator, err := discovery.New(options.Discovery)
			if err != nil {
				t.Fatal(err)
			}
			provider, err := kdcdiscovery.New(locator, options.Realm, observe.Hooks{})
			if err != nil {
				t.Fatal(err)
			}
			credentials, err := kerberos.New(kerberos.Options{Keytab: options.Keytab, Principal: options.Principal, Realm: options.Realm, KDCProvider: provider})
			if err != nil {
				t.Fatal(err)
			}
			cleanupCombined(t, func(ctx context.Context) error { return errors.Join(credentials.Close(ctx), locator.Close(ctx)) })
			borrowed, err := adclient.New(adclient.Options{Locator: locator, Credentials: credentials, Realm: options.Realm, Trust: options.Trust, Protection: protection, BaseDN: "DC=example,DC=test"})
			if err != nil {
				t.Fatal(err)
			}
			if value, readErr := readRecipient(t.Context(), borrowed, "alice"); readErr != nil || value == "" {
				t.Fatal(value, readErr)
			}
			if _, readErr := readRecipient(t.Context(), borrowed, "missing"); !errors.Is(readErr, directory.ErrNotFound) {
				t.Fatal(readErr)
			}
			snapshot, err := locator.Snapshot(discovery.RoleLDAP)
			if err != nil || len(snapshot.Candidates) != 1 || snapshot.Candidates[0].Health.Status != discovery.HealthHealthy {
				t.Fatal("absence polluted endpoint health", snapshot, err)
			}
			if closeErr := borrowed.Close(t.Context()); closeErr != nil {
				t.Fatal(closeErr)
			}
			if _, locateErr := locator.Locate(t.Context(), discovery.Request{}); locateErr != nil {
				t.Fatal("borrowed locator was closed", locateErr)
			}
			lease, err := credentials.Acquire(t.Context())
			if err != nil {
				t.Fatal("borrowed credentials were closed", err)
			}
			lease.Release()
		})
	}
}

type failureConn struct {
	net.Conn
	cause error
}

func (conn failureConn) Close() error { return errors.Join(conn.Conn.Close(), conn.cause) }

func TestSDKCombinedNoReplayAndCleanupFailure(t *testing.T) {
	t.Parallel()
	options, _ := combinedFixture(t)
	cause := errors.New("synthetic composed cleanup failure")
	options.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil || net.ParseIP(host) == nil {
			t.Error("ambient LDAP resolution", address)
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return failureConn{conn, cause}, nil
	}
	owner, err := adclient.NewKeytab(options)
	if err != nil {
		t.Fatal(err)
	}
	if _, readErr := readRecipient(t.Context(), owner, "alice"); readErr != nil {
		t.Fatal(readErr)
	}
	if closeErr := owner.Close(t.Context()); !errors.Is(closeErr, cause) {
		t.Fatal("cleanup failure hidden", closeErr)
	}

	var calls atomic.Int32
	options.DialContext = func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("private outage")}
	}
	failed, err := adclient.NewKeytab(options)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readRecipient(t.Context(), failed, "alice"); err == nil || errors.Is(err, directory.ErrNotFound) || calls.Load() != 1 {
		t.Fatal("hidden outage/replay", err, calls.Load())
	}
	if _, err := readRecipient(t.Context(), failed, "alice"); !errors.Is(err, discovery.ErrBackoff) || calls.Load() != 1 {
		t.Fatal("unavailable endpoint not fenced", err, calls.Load())
	}
	if err := failed.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestSDKCombinedIndependentConcurrentOwners(t *testing.T) {
	t.Parallel()
	options, _ := combinedFixture(t)
	first, err := adclient.NewKeytab(options)
	if err != nil {
		t.Fatal(err)
	}
	second, err := adclient.NewKeytab(options)
	if err != nil {
		t.Fatal(err)
	}
	cleanupCombined(t, func(ctx context.Context) error { return errors.Join(first.Close(ctx), second.Close(ctx)) })
	var workers sync.WaitGroup
	for _, owner := range []*adclient.Client{first, second} {
		workers.Go(func() {
			if value, err := readRecipient(t.Context(), owner, "alice"); value != "alice@example.test" || err != nil {
				t.Error(value, err)
			}
		})
	}
	workers.Wait()
	if err := first.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := readRecipient(t.Context(), second, "alice"); err != nil {
		t.Fatal("one owner closed another", err)
	}
}

func checkRootDSEControls(t *testing.T, request *ber.Packet) {
	t.Helper()
	if len(request.Children) != 3 {
		return
	}
	for _, packet := range request.Children[2].Children {
		control, controlErr := ldap.DecodeControl(packet)
		if controlErr != nil || control.GetControlType() == ldap.ControlTypePaging || control.GetControlType() == "1.2.840.113556.1.4.1339" {
			t.Error("RootDSE requested irrelevant paging or naming-context policy", controlErr)
		}
	}
}
