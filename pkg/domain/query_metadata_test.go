package domain

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	bolterrors "go.etcd.io/bbolt/errors"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestWinbindMetadataAdmissionKeepsCancellationCause(t *testing.T) {
	const (
		username    = "alice"
		userSID     = "S-1-5-21-5-7-6-1001"
		hostname    = "host"
		machine     = "computer"
		computerSID = "S-1-5-21-5-7-6-3001"
	)
	d := identityDomain(t, posixEntry(username, "user", "1001", "2001", userSID),
		posixEntry(hostname+"$", machine, "", "", computerSID))
	for _, lookup := range []struct {
		name  string
		run   func(*Domain) (string, int, error)
		value string
		kind  int
	}{
		{name: "lookup-name", value: userSID, kind: 1, run: func(d *Domain) (string, int, error) {
			return d.LookupName(username)
		}},
		{name: "lookup-sid", value: username, kind: 1, run: func(d *Domain) (string, int, error) {
			return d.LookupSID(userSID)
		}},
		{name: "lookup-computer-sid", value: computerSID, kind: 0, run: func(d *Domain) (string, int, error) {
			sid, err := d.GetComputerSID(hostname)
			return sid, 0, err
		}},
	} {
		t.Run(lookup.name, func(t *testing.T) {
			if value, kind, err := lookup.run(d); value != lookup.value || kind != lookup.kind || err != nil {
				t.Fatalf("warm lookup = %q, %d, %v; want %q, %d, nil", value, kind, err, lookup.value, lookup.kind)
			}
			cause := errors.New("caller ended metadata lookup")
			t.Run("canceled", func(t *testing.T) {
				ctx, cancel := context.WithCancelCause(t.Context())
				cancel(cause)
				checkCanceledMetadata(ctx, t, cause, d, lookup.run)
			})
			t.Run("expired", func(t *testing.T) {
				ctx, cancel := context.WithDeadlineCause(t.Context(), time.Time{}, cause)
				defer cancel()
				checkCanceledMetadata(ctx, t, cause, d, lookup.run)
			})
		})
	}
}

func checkCanceledMetadata(
	ctx context.Context,
	t *testing.T,
	cause error,
	d *Domain,
	lookup func(*Domain) (string, int, error),
) {
	t.Helper()
	value, kind, err := lookup(d.WithContext(ctx))
	if value != "" || kind != 0 {
		t.Errorf("canceled lookup published %q, kind %d", value, kind)
	}
	if !errors.Is(err, ctx.Err()) || !errors.Is(err, cause) {
		t.Errorf("lookup error = %v; want status %v and cause %v", err, ctx.Err(), cause)
	}
}

func TestDomainMetadataCancellation(t *testing.T) {
	const (
		netbios    = "EXAMPLE"
		domainSID  = "S-1-5-21-5-7-6"
		machineSID = "S-1-5-21-5-7-6-3001"
	)
	d := metadataCancellationDomain(t, netbios, domainSID, machineSID)
	for _, lookup := range []struct {
		name string
		want string
		run  func(*Domain) (string, int, error)
	}{
		{name: "netbios name", want: netbios, run: func(d *Domain) (string, int, error) {
			name, err := d.GetNetbiosName()
			return name, 0, err
		}},
		{name: "domain sid", want: domainSID, run: func(d *Domain) (string, int, error) {
			sid, err := d.GetDomainSID()
			return string(sid), 0, err
		}},
		{name: "computer sid", want: machineSID, run: func(d *Domain) (string, int, error) {
			sid, err := d.GetComputerSID("host")
			return sid, 0, err
		}},
	} {
		t.Run(lookup.name, func(t *testing.T) {
			value, _, err := lookup.run(d)
			if err != nil || value != lookup.want {
				t.Fatalf("warm metadata = %q, %v; want %q", value, err, lookup.want)
			}
			cause := errors.New("caller stopped domain metadata lookup")
			t.Run("expired at entry", func(t *testing.T) {
				ctx, cancel := context.WithDeadlineCause(t.Context(), time.Time{}, cause)
				defer cancel()
				checkCanceledMetadata(ctx, t, cause, d, lookup.run)
			})
			t.Run("canceled at scan admission", func(t *testing.T) {
				parent, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				ctx := &cancellingIdentityContext{
					Context: parent, checks: atomic.Int64{}, cancel: func() { cancel(cause) },
				}
				// One lookup admission check and two warm snapshot checks precede the scan.
				ctx.checks.Store(4)
				checkCanceledMetadata(ctx, t, cause, d, lookup.run)
			})
			t.Run("canceled at publication", func(t *testing.T) {
				parent, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				ctx := &cancellingIdentityContext{
					Context: parent, checks: atomic.Int64{}, cancel: func() { cancel(cause) },
				}
				const initialChecks = 1 << 30
				ctx.checks.Store(initialChecks)
				if value, _, err := lookup.run(d.WithContext(ctx)); value != lookup.want || err != nil {
					t.Fatalf("warm metadata = %q, %v; want %q", value, err, lookup.want)
				}
				ctx.checks.Store(initialChecks - ctx.checks.Load())
				checkCanceledMetadata(ctx, t, cause, d, lookup.run)
			})
		})
	}
}

func metadataCancellationDomain(t *testing.T, netbios, domainSID, machineSID string) *Domain {
	t.Helper()
	const (
		classAttr   = "objectClass"
		domainClass = "domainDNS"
		netbiosAttr = "netBIOSName"
		sidAttr     = "objectSid"
	)
	return identityDomain(t, ldap.NewEntry("DC=example,DC=test", map[string][]string{
		classAttr: {domainClass}, netbiosAttr: {netbios}, sidAttr: {domainSID},
	}), posixEntry("host$", "computer", "", "", machineSID))
}

func TestQueryMetadataRejectsDuplicateCandidates(t *testing.T) {
	for _, attribute := range []string{"netbios", "domain-sid", "computer-sid"} {
		t.Run(attribute, func(t *testing.T) {
			attrs := map[string][]string{"objectClass": {"domainDNS"}, "netBIOSName": {"EXAMPLE"}, "objectSid": {"S-1-5-21-5-7-6"}}
			if attribute == "computer-sid" {
				attrs["objectClass"] = []string{"computer"}
				attrs["sAMAccountName"] = []string{"host$"}
			}
			d := identityDomain(t, ldap.NewEntry("CN=first,DC=example,DC=test", attrs), ldap.NewEntry("CN=second,DC=example,DC=test", attrs))
			var value string
			var err error
			switch attribute {
			case "netbios":
				value, err = d.GetNetbiosName()
			case "domain-sid":
				var sid SID
				sid, err = d.GetDomainSID()
				value = string(sid)
			case "computer-sid":
				value, err = d.GetComputerSID("host")
			}
			if value != "" || !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
				t.Fatalf("duplicate metadata first-wins: %q %v", value, err)
			}
		})
	}
}

func TestWarmQueryMetadataCannotHideClosedStorage(t *testing.T) {
	user := posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	d := identityDomain(t, user, ldap.NewEntry("DC=example,DC=test", map[string][]string{
		"objectClass": {"domainDNS"}, "netBIOSName": {"EXAMPLE"}, "objectSid": {"S-1-5-21-5-7-6"},
	}), ldap.NewEntry("CN=host,DC=example,DC=test", map[string][]string{
		"objectClass": {"computer"}, "sAMAccountName": {"host$"}, "objectSid": {"S-1-5-21-5-7-6-3001"},
	}))
	calls := []func() (string, error){
		d.GetNetbiosName,
		func() (string, error) { sid, err := d.GetDomainSID(); return string(sid), err },
		func() (string, error) { return d.GetComputerSID("host") },
		func() (string, error) { sid, _, err := d.LookupName("alice"); return sid, err },
		func() (string, error) { name, _, err := d.LookupSID("S-1-5-21-5-7-6-1001"); return name, err },
		func() (string, error) { return d.ResolveMemberName(user.DN) },
	}
	for _, call := range calls {
		if value, err := call(); err != nil || value == "" {
			t.Fatalf("warm fixture failed: %q %v", value, err)
		}
	}
	if err := persist.Global().Close(); err != nil {
		t.Fatal(err)
	}
	for _, call := range calls {
		if value, err := call(); value != "" || !errors.Is(err, bolterrors.ErrDatabaseNotOpen) {
			t.Fatalf("closed storage became stale success/absence: %q %v", value, err)
		}
	}
}
