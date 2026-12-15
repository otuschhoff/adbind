package identityquery

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/nssdb"
	"github.com/otuschhoff/ldap/v3"
)

func databaseService(t *testing.T, scopes ...Scope) *Service {
	t.Helper()
	if len(scopes) == 0 {
		scopes = []Scope{{}}
	}
	for i := range scopes {
		scopes[i].DNSName = fmt.Sprintf("d%d.test", i)
		scopes[i].Aliases = []string{fmt.Sprintf("D%d", i)}
		scopes[i].Open = func(context.Context) (Backend, func() error) {
			t.Error("database opened POSIX backend/cache")
			return nil, nil
		}
	}
	service, err := New(scopes)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Retire)
	return service
}

func databaseScope() Scope {
	return Scope{
		Services: func(context.Context) ([]nssdb.Service, error) {
			return []nssdb.Service{
				{Name: "svc", Aliases: []string{"alias"}, Port: 1234, Protocol: "tcp"}, {Name: "svc", Port: 1234, Protocol: "udp"},
			}, nil
		},
		Hosts: func(context.Context) ([]nssdb.Host, error) {
			return []nssdb.Host{{
				Name: "host", Aliases: []string{"host-alias"}, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")},
			}}, nil
		},
		Networks: func(context.Context) ([]nssdb.Network, error) {
			return []nssdb.Network{{
				Name: "net", Aliases: []string{"net-alias"}, Address: netip.MustParseAddr("192.0.2.0"),
			}}, nil
		},
		DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
			return func(context.Context) error { return nil }, nil
		},
	}
}

func TestDatabaseLookupsRouteAndDiscriminate(t *testing.T) {
	service := databaseService(t, databaseScope())
	for _, name := range []string{"svc", "ALIAS", "D0\\svc", "svc@d0.test"} {
		record, err := service.ServiceByName(t.Context(), name, "")
		if err != nil || record.Name != "svc" || record.Protocol != "tcp" || record.Port != 1234 {
			t.Fatal(record, err)
		}
	}
	if record, err := service.ServiceByPort(t.Context(), 1234, "UDP"); err != nil || record.Protocol != "udp" {
		t.Fatal(record, err)
	}
	if _, err := service.ServiceByPort(t.Context(), 1234, "sctp"); CodeOf(err) != NotFound {
		t.Fatal(err)
	}
	if record, err := service.HostByName(t.Context(), "host-alias@d0.test"); err != nil || len(record.Addresses) != 2 {
		t.Fatal(record, err)
	}
	if _, err := service.HostByAddress(t.Context(), netip.MustParseAddr("2001:db8::1")); err != nil {
		t.Fatal(err)
	}
	if _, err := service.NetworkByName(t.Context(), "net-alias"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.NetworkByAddress(t.Context(), netip.MustParseAddr("192.0.2.0")); err != nil {
		t.Fatal(err)
	}
	if _, err := service.HostByAddress(t.Context(), netip.Addr{}); CodeOf(err) != InvalidRequest {
		t.Fatal(err)
	}
	if _, err := service.NetworkByAddress(t.Context(), netip.MustParseAddr("::1")); CodeOf(err) != InvalidRequest {
		t.Fatal(err)
	}
	for _, name := range []string{"", "FOREIGN\\host", "host@foreign.test", "bad name", "a/b"} {
		if _, err := service.HostByName(t.Context(), name); CodeOf(err) != InvalidRequest {
			t.Fatal(name, err)
		}
	}
	collision := databaseService(t, databaseScope(), databaseScope())
	if _, err := collision.HostByName(t.Context(), "host"); CodeOf(err) != Ambiguous {
		t.Fatal("cross-domain host first-picked", err)
	}
	if _, err := collision.ServiceByName(t.Context(), "svc", "tcp"); CodeOf(err) != Ambiguous {
		t.Fatal("cross-domain service first-picked", err)
	}
	if _, err := collision.HostByName(t.Context(), "host@d1.test"); err != nil {
		t.Fatal(err)
	}
	unconfigured := databaseService(t, databaseScope(), Scope{})
	if _, err := unconfigured.HostByName(t.Context(), "host"); CodeOf(err) != Unsupported {
		t.Fatal("missing domain provider falsely certified uniqueness", err)
	}
}

func TestDatabaseFailuresNeverBecomeAbsentOrPartial(t *testing.T) {
	for cause, want := range map[error]Code{
		directoryquery.ErrSchema: Unsupported, directoryquery.ErrUnstable: Busy, nssdb.ErrTooLarge: TooLarge,
		ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("source base missing")): Unavailable,
		ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("denied")):  Denied,
		errors.New("offline"): Unavailable,
	} {
		scope := databaseScope()
		scope.Services = func(context.Context) ([]nssdb.Service, error) {
			return []nssdb.Service{{Name: "partial", Protocol: "tcp"}}, cause
		}
		service := databaseService(t, scope)
		if record, err := service.ServiceByName(t.Context(), "svc", "tcp"); record.Name != "" || CodeOf(err) != want {
			t.Fatal(record, err, want)
		}
	}
	scope := databaseScope()
	scope.Hosts = func(context.Context) ([]nssdb.Host, error) { return []nssdb.Host{{Name: "corrupt"}}, nil }
	service := databaseService(t, scope)
	if _, err := service.HostByName(t.Context(), "host"); CodeOf(err) == Found || CodeOf(err) == NotFound {
		t.Fatal("corrupt provider accepted", err)
	}
	scope = databaseScope()
	scope.Hosts = func(context.Context) ([]nssdb.Host, error) { return nil, nil }
	service = databaseService(t, scope)
	if _, err := service.HostByName(t.Context(), "absent"); CodeOf(err) != NotFound {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := service.HostByName(ctx, "host"); CodeOf(err) != Cancelled {
		t.Fatal(err)
	}
	service.Retire()
	if _, err := service.HostByName(t.Context(), "host"); CodeOf(err) != Busy {
		t.Fatal(err)
	}
}

func TestDatabaseEnumerationOwnsDetachedFencedLeases(t *testing.T) {
	service := databaseService(t, databaseScope())
	baseline := service.EnumerationUsage()
	encoder := DatabaseEncoder{
		Service: func(record nssdb.Service) ([]byte, error) { return []byte(record.Name + "/" + record.Protocol), nil },
		Host:    func(record nssdb.Host) ([]byte, error) { return []byte(record.Name), nil },
		Network: func(record nssdb.Network) ([]byte, error) { return []byte(record.Name), nil },
	}
	var session EnumerationSession
	defer session.Close()
	for kind := ServicesDatabase; kind <= NetworksDatabase; kind++ {
		if err := session.ResetDatabase(t.Context(), service, kind, encoder); err != nil {
			t.Fatal(err)
		}
	}
	if service.EnumerationUsage().Leases != baseline.Leases+3 {
		t.Fatal("database cursors not independently owned", service.EnumerationUsage())
	}
	records, err := session.NextDatabase(t.Context(), service, ServicesDatabase, encoder, 1, 1024)
	if err != nil || len(records) != 1 || string(records[0].Data) != "svc/tcp" {
		t.Fatal(records, err)
	}
	records[0].Data[0] = 'X'
	if resetErr := session.ResetDatabase(t.Context(), service, ServicesDatabase, encoder); resetErr != nil {
		t.Fatal(resetErr)
	}
	records, err = session.NextDatabase(t.Context(), service, ServicesDatabase, encoder, 10, 1024)
	if err != nil || len(records) != 2 || string(records[0].Data) != "svc/tcp" {
		t.Fatal(records, err)
	}
	if _, err := session.NextDatabase(t.Context(), service, ServicesDatabase, encoder, 10, 1024); CodeOf(err) != EnumerationEnd {
		t.Fatal(err)
	}
	lease := session.databases[HostsDatabase].lease
	lease.mu.Lock()
	lease.expires = time.Now().Add(-time.Second)
	lease.mu.Unlock()
	if _, err := session.NextDatabase(t.Context(), service, HostsDatabase, encoder, 1, 1024); CodeOf(err) != Busy {
		t.Fatal(err)
	}
	if _, err := session.NextDatabase(t.Context(), service, HostsDatabase, encoder, 1, 1024); CodeOf(err) != Busy {
		t.Fatal("expired cursor implicitly restarted", err)
	}
	if err := session.ResetDatabase(t.Context(), service, HostsDatabase, encoder); err != nil {
		t.Fatal(err)
	}
	service.Retire()
	if _, err := session.NextDatabase(t.Context(), service, HostsDatabase, encoder, 1, 1024); CodeOf(err) != Busy {
		t.Fatal(err)
	}
	session.Close()
	if got := service.EnumerationUsage(); got != baseline {
		t.Fatal("database leases/bytes leaked", got, baseline)
	}
}

func TestDatabaseEnumerationCheckpointAndCapacityFailures(t *testing.T) {
	scope := databaseScope()
	invalid := false
	scope.DatabaseCheckpoint = func(context.Context) (func(context.Context) error, error) {
		return func(context.Context) error {
			if invalid {
				return errors.New("source changed")
			}
			return nil
		}, nil
	}
	service := databaseService(t, scope)
	encoder := DatabaseEncoder{Host: func(record nssdb.Host) ([]byte, error) { return []byte(record.Name), nil }}
	lease, err := service.EnumerateDatabase(t.Context(), HostsDatabase, encoder)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	invalid = true
	if records, pageErr := lease.Page(t.Context(), service, 1, 1024); records != nil || pageErr == nil || CodeOf(pageErr) == EnumerationEnd {
		t.Fatal(records, pageErr)
	}
	invalid = false
	lease, err = service.EnumerateDatabase(t.Context(), HostsDatabase, encoder)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	if records, err := lease.Page(t.Context(), service, 1, 1); records != nil || CodeOf(err) != TooLarge {
		t.Fatal(records, err)
	}
	scope.DatabaseCheckpoint = nil
	if _, err := databaseService(t, scope).EnumerateDatabase(t.Context(), HostsDatabase, encoder); CodeOf(err) != Unsupported {
		t.Fatal(err)
	}
}

func TestDatabaseInvalidEnumerationDoesNotReadSource(t *testing.T) {
	scope := databaseScope()
	scope.DatabaseCheckpoint = func(context.Context) (func(context.Context) error, error) {
		t.Error("invalid/disabled database read a checkpoint")
		return nil, nil
	}
	scope.Services = nil
	service := databaseService(t, scope)
	encoder := DatabaseEncoder{Service: func(nssdb.Service) ([]byte, error) { return nil, nil }}
	if _, err := service.EnumerateDatabase(t.Context(), ServicesDatabase, encoder); CodeOf(err) != Unsupported {
		t.Fatal(err)
	}
	if _, err := service.EnumerateDatabase(t.Context(), HostsDatabase, encoder); CodeOf(err) != InvalidRequest {
		t.Fatal(err)
	}
	if _, err := service.EnumerateDatabase(t.Context(), DatabaseKind(255), encoder); CodeOf(err) != InvalidRequest {
		t.Fatal(err)
	}
	var session EnumerationSession
	if err := session.EndDatabase(DatabaseKind(255)); CodeOf(err) != InvalidRequest {
		t.Fatal(err)
	}
	if err := session.FailDatabase(DatabaseKind(255)); CodeOf(err) != InvalidRequest {
		t.Fatal(err)
	}
}
