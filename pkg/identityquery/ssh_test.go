package identityquery

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/sshkeys"
	"github.com/otuschhoff/ldap/v3"
)

func sshScope(t *testing.T) Scope {
	t.Helper()
	key, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)).Public())
	if err != nil {
		t.Fatal(err)
	}
	return Scope{
		SSHUsers: func(context.Context) ([]sshkeys.Record, error) {
			return []sshkeys.Record{{Name: "Alice", Keys: [][]byte{key.Marshal()}}, {Name: "keyless"}}, nil
		},
		SSHHosts: func(context.Context) ([]sshkeys.Record, error) {
			return []sshkeys.Record{{Name: "host.example.test", Aliases: []string{"alias.example.test"}, Keys: [][]byte{key.Marshal()}}}, nil
		},
		DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
			return func(context.Context) error { return nil }, nil
		},
	}
}

func TestSSHNamesDomainsKnownEmptyAndReadOnlyAliases(t *testing.T) {
	s := databaseService(t, sshScope(t))
	for _, query := range []struct{ name, domain string }{{"alice", ""}, {"D0\\ALICE", ""}, {"alice@d0.test", ""}, {"alice", "D0"}} {
		record, err := s.SSHUserKeys(t.Context(), query.name, query.domain)
		if err != nil || record.Name != "Alice@d0.test" || len(record.Keys) != 1 {
			t.Fatal(record, err)
		}
	}
	if record, err := s.SSHUserKeys(t.Context(), "keyless", ""); err != nil || len(record.Keys) != 0 {
		t.Fatal(record, err)
	}
	if _, err := s.SSHUserKeys(t.Context(), "missing", ""); CodeOf(err) != NotFound {
		t.Fatal(err)
	}
	for _, alias := range []string{"", "host.example.test", "alias.example.test", "alias.example.test@d0.test"} {
		record, err := s.SSHHostKeys(t.Context(), "ALIAS.example.test", alias, "D0")
		if err != nil || record.Name != "host.example.test" {
			t.Fatal(record, err)
		}
	}
	for _, query := range []struct{ name, alias, domain string }{
		{"host.example.test", "unpublished", ""},
		{"host.example.test", "alias.example.test@other.test", ""},
		{"host.example.test", "*.example.test", ""},
		{"alice@d0.test", "", "unknown"},
		{" alice", "", ""},
		{"alice", "", " D0"},
		{"alice\n", "", ""},
	} {
		if _, err := s.SSHHostKeys(t.Context(), query.name, query.alias, query.domain); CodeOf(err) != InvalidRequest {
			t.Fatal(query, err)
		}
	}
	if _, err := databaseService(t, sshScope(t), sshScope(t)).SSHUserKeys(t.Context(), "alice", ""); CodeOf(err) != Ambiguous {
		t.Fatal("first-picked domain", err)
	}
	if _, err := databaseService(t, sshScope(t), Scope{}).SSHUserKeys(t.Context(), "alice", ""); CodeOf(err) != Unsupported {
		t.Fatal("unconfigured domain certified uniqueness", err)
	}
	if record, err := databaseService(t, sshScope(t), Scope{}).SSHUserKeys(t.Context(), "alice", "D0"); err != nil || len(record.Keys) != 1 {
		t.Fatal("qualified scope not isolated", record, err)
	}
}

func TestSSHSourceErrorsCheckpointsAndLifetime(t *testing.T) {
	for cause, want := range map[error]Code{
		sshkeys.ErrInvalid: InvalidMapping, sshkeys.ErrTooLarge: TooLarge, directoryquery.ErrSchema: Unsupported, directoryquery.ErrUnstable: Busy,
		errors.New("outage"): Unavailable, ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("missing base")): Unavailable,
		ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("denied")): Denied,
		context.Canceled: Cancelled, context.DeadlineExceeded: Deadline,
		&Error{Code: NotFound, Cause: errors.New("uncertified absence")}: Unavailable,
	} {
		scope := sshScope(t)
		scope.SSHUsers = func(context.Context) ([]sshkeys.Record, error) { return nil, cause }
		if _, err := databaseService(t, scope).SSHUserKeys(t.Context(), "alice", ""); CodeOf(err) != want || !errors.Is(err, cause) {
			t.Fatal(want, err)
		}

	}
	for _, mode := range []string{"missing-checkpoint", "nil-fence", "changed-fence", "invalid-dto", "retired", "cancelled", "provider-retirement"} {
		t.Run(mode, func(t *testing.T) {
			scope := sshScope(t)
			want := Unavailable
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch mode {
			case "missing-checkpoint":
				scope.DatabaseCheckpoint = nil
				want = Unsupported
			case "nil-fence":
				scope.DatabaseCheckpoint = func(context.Context) (func(context.Context) error, error) { return nil, nil }
			case "changed-fence":
				scope.DatabaseCheckpoint = func(context.Context) (func(context.Context) error, error) {
					return func(context.Context) error { return &Error{Code: Busy} }, nil
				}
				want = Busy
			case "invalid-dto":
				scope.SSHUsers = func(context.Context) ([]sshkeys.Record, error) {
					return []sshkeys.Record{{Name: "alice", Keys: [][]byte{[]byte("bad")}}}, nil
				}
				want = InvalidMapping
			case "retired", "provider-retirement":
				want = Busy
			case "cancelled":
				cancel()
				want = Cancelled
			}
			service := databaseService(t, scope)
			if mode == "retired" {
				service.Retire()
			}
			if mode == "provider-retirement" {
				service.scopes[0].SSHUsers = func(context.Context) ([]sshkeys.Record, error) { service.Retire(); return nil, nil }
			}
			if _, err := service.SSHUserKeys(ctx, "alice", ""); CodeOf(err) != want {
				t.Fatal(want, err)
			}
		})
	}
	var missing *Service
	if _, err := missing.SSHUserKeys(t.Context(), "alice", ""); CodeOf(err) != InvalidRequest {
		t.Fatal(err)
	}
	//lint:ignore SA1012 Exercise explicit nil-context rejection.
	if _, err := databaseService(t, sshScope(t)).SSHUserKeys(nil, "alice", ""); CodeOf(err) != InvalidRequest { //nolint:staticcheck // SA1012: intentionally test nil-context refusal.
		t.Fatal(err)
	}
}

func TestSSHCrossScopeExactProjectionAndRecordBounds(t *testing.T) {
	for _, prefix := range []int{925, 926} {
		scope := sshScope(t)
		scope.SSHUsers = func(context.Context) ([]sshkeys.Record, error) {
			records := make([]sshkeys.Record, 256)
			for i := range records {
				records[i].Name = strings.Repeat("x", prefix) + fmt.Sprintf("%03d", i)
			}
			return records, nil
		}
		_, err := databaseService(t, scope, scope).SSHUserKeys(t.Context(), "missing", "")
		want := NotFound
		if prefix == 926 {
			want = TooLarge
		}
		if CodeOf(err) != want {
			t.Fatal("combined projection threshold", prefix, err)
		}
	}
	for _, extra := range []bool{false, true} {
		first, second := sshScope(t), sshScope(t)
		provider := func(n int) func(context.Context) ([]sshkeys.Record, error) {
			return func(context.Context) ([]sshkeys.Record, error) {
				records := make([]sshkeys.Record, n)
				for i := range records {
					records[i].Name = fmt.Sprintf("user-%d", i)
				}
				return records, nil
			}
		}
		first.SSHUsers = provider(2048)
		n := 2048
		if extra {
			n++
		}
		second.SSHUsers = provider(n)
		_, err := databaseService(t, first, second).SSHUserKeys(t.Context(), "missing", "")
		want := NotFound
		if extra {
			want = TooLarge
		}
		if CodeOf(err) != want {
			t.Fatal("combined record threshold", n, err)
		}
	}
}
