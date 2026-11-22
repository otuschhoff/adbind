package identityquery

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/sudorules"
)

func TestSudoCrossDomainIdentityOwnershipAndIncompleteCoverage(t *testing.T) {
	for _, mode := range []string{"unique", "duplicate-name", "qualified-name", "uid-collision", "gid-collision", "offline-other-domain", "disabled-provider", "qualified-provider"} {
		t.Run(mode, func(t *testing.T) {
			a, b := fixtureBackend(), fixtureBackend()
			b.users = []*ldapattr.UserInfo{{Username: "bob", UID: 1002, GID: 3001, SID: "S-1-5-21-3-6-5-1002", DN: "CN=bob,DC=b,DC=test"}}
			b.groups = []*ldapattr.GroupInfo{{Name: "primary", GID: 3001, SID: "S-1-5-21-3-6-5-3001", DN: "CN=primary,DC=b,DC=test"}}
			name, want := "alice", Found
			switch mode {
			case "duplicate-name", "qualified-name":
				b.users[0].Username = "alice"
				if mode == "qualified-name" {
					name = "alice@a.test"
				} else {
					want = Ambiguous
				}
			case "uid-collision":
				b.users[0].UID = 1001
				want = Ambiguous
			case "gid-collision":
				b.groups[0].GID = 2001
				want = Ambiguous
			case "offline-other-domain":
				b.err = errors.New("other owner unavailable")
				want = Unavailable
			case "disabled-provider":
				want = Unsupported
			case "qualified-provider":
				name = "A\\alice"
			}
			calls := [2]int{}
			scopes := make([]Scope, 2)
			for i, backend := range []*memoryBackend{a, b} {
				domain := []string{"a.test", "b.test"}[i]
				scopes[i] = Scope{
					DNSName: domain, Aliases: []string{strings.ToUpper(domain[:1])},
					Open: func(ctx context.Context) (Backend, func() error) {
						backendCopy := *backend
						backendCopy.ctx = ctx
						return &backendCopy, func() error { return nil }
					},
					DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
						return func(context.Context) error { return nil }, nil
					},
					Sudo: func(context.Context) ([]sudorules.Rule, error) {
						calls[i]++
						return []sudorules.Rule{sudoRule(domain, "ALL")}, nil
					},
				}
			}
			if mode == "disabled-provider" || mode == "qualified-provider" {
				scopes[1].Sudo = nil
			}
			s, err := New(scopes)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Retire()
			records, err := s.SudoRules(t.Context(), name, 1001, false)
			if CodeOf(err) != want {
				t.Fatal(mode, records, err)
			}
			if want == Found {
				if len(records) != 1 || records[0].Name != "a.test" || calls != [2]int{1, 0} {
					t.Fatal("queried wrong rule owner", records, calls)
				}
			} else if records != nil || calls != [2]int{} {
				t.Fatal("failed identity leaked provider work", records, calls)
			}
		})
	}
}

func TestSudoCandidateQualifiersAndSharedRequestValidation(t *testing.T) {
	s := sudoService(t, func(scope *Scope, _ *memoryBackend) {
		scope.Sudo = func(context.Context) ([]sudorules.Rule, error) {
			return []sudorules.Rule{sudoRule("dns-backslash", "a.test\\alice"), sudoRule("dns-at", "alice@a.test"), sudoRule("alias-backslash", "A\\alice"), sudoRule("alias-at", "alice@A")}, nil
		}
	})
	for _, name := range []string{"alice", "alice@a.test", "A\\alice"} {
		if records, err := s.SudoRules(t.Context(), name, 1001, false); err != nil || len(records) != 4 {
			t.Fatal("lost equivalent owner qualifier", name, records, err)
		}
	}
	for _, name := range []string{"", "a lice", "a\tlice", "a\u00a0lice", "alice\x00"} {
		if _, err := s.SudoRules(t.Context(), name, 1001, false); CodeOf(err) != InvalidRequest {
			t.Fatal(name, err)
		}
	}
	if _, err := s.SudoRules(t.Context(), "alice", ^uint32(0), false); CodeOf(err) != InvalidRequest {
		t.Fatal("UID sentinel admitted", err)
	}
}
