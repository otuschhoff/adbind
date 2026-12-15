package automount

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/ldap/v3"
)

func TestSafeSourceAndServerDiagnostics(t *testing.T) {
	root, entries := hierarchy("rfc2307bis", fixtureBase, 1)
	set(entries[3], "automountInformation", "secret\ninjected log line")
	_, err := decodeSnapshot(schemaPolicy("rfc2307bis", fixtureBase), root, entries)
	var source *sourceError
	if !errors.Is(err, ErrSchema) || !errors.As(err, &source) || source.dn != entries[3].DN ||
		strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "\n") {
		t.Fatal("schema diagnostic lost source or leaked map data", err)
	}
	bounded := sourceFailure("CN=\n"+strings.Repeat("x", 9000), ErrSchema)
	if len(bounded.Error()) > 2200 || strings.Contains(bounded.Error(), "\n") {
		t.Fatal("source diagnostics are unbounded or injectable")
	}
	upstream := ldap.NewError(ldap.LDAPResultTimeLimitExceeded, errors.New("secret"+strings.Repeat("x", 10000)))
	safe := &operationError{"automount LDAP search", upstream}
	if strings.Contains(safe.Error(), "secret") || len(safe.Error()) > 100 || !ldap.IsErrorWithCode(safe, ldap.LDAPResultTimeLimitExceeded) {
		t.Fatal("LDAP diagnostics lost result classification or retained untrusted text", safe)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if snapshot, err := decodeSnapshotContext(ctx, schemaPolicy("rfc2307bis", fixtureBase), root, entries); snapshot != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("decoding ignored cancellation", err)
	}
	set(entries[3], "objectGUID", string(make([]byte, 16)))
	if _, err := decodeSnapshot(schemaPolicy("rfc2307bis", fixtureBase), root, entries); !errors.Is(err, ErrSchema) {
		t.Fatal("zero GUID was accepted", err)
	}
}
