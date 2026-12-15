package identityquery

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/netgroup"
	"github.com/otuschhoff/ldap/v3"
)

func netgroupService(t *testing.T, providers ...func(context.Context, string) ([]netgroup.Triple, error)) *Service {
	t.Helper()
	scopes := make([]Scope, len(providers))
	for i, provider := range providers {
		scopes[i] = Scope{
			DNSName: fmt.Sprintf("d%d.test", i), Aliases: []string{fmt.Sprintf("D%d", i)}, Netgroups: provider,
			Open: func(context.Context) (Backend, func() error) {
				t.Error("netgroup query incorrectly depends on the identity cache/backend")
				return nil, nil
			},
		}
	}
	s, err := New(scopes)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Retire)
	return s
}

func TestNetgroupRoutingDoesNotInventProvidersOrMergeDomains(t *testing.T) {
	provider := func(_ context.Context, name string) ([]netgroup.Triple, error) {
		if name == "root" {
			return []netgroup.Triple{{Host: "HOST", User: "user@literal", Domain: "*"}}, nil
		}
		if name == "empty" {
			return nil, nil
		}
		return nil, netgroup.ErrNotFound
	}
	service := netgroupService(t, provider)
	for _, name := range []string{"root", "D0\\root", "root@d0.test"} {
		if got, err := service.Netgroup(t.Context(), name); err != nil || len(got) != 1 || got[0].User != "user@literal" {
			t.Fatal("qualifier or literal field changed", name, got, err)
		}
	}
	if got, err := service.Netgroup(t.Context(), "empty"); err != nil || len(got) != 0 {
		t.Fatal("empty became absent", got, err)
	}
	if got, err := service.Netgroup(t.Context(), "absent"); got != nil || CodeOf(err) != NotFound {
		t.Fatal("absence did not survive semantic boundary", got, err)
	}
	for _, name := range []string{"", "FOREIGN\\root", "root@foreign.test", "bad,name", "a/b"} {
		if got, err := service.Netgroup(t.Context(), name); got != nil || CodeOf(err) != InvalidRequest {
			t.Fatal("invalid qualifier/name used a provider", name, got, err)
		}
	}
	multiple := netgroupService(t, provider, provider)
	if _, err := multiple.Netgroup(t.Context(), "root"); CodeOf(err) != Ambiguous {
		t.Fatal("colliding groups were merged or first-picked", err)
	}
	if got, err := multiple.Netgroup(t.Context(), "D1\\root"); err != nil || len(got) != 1 {
		t.Fatal("explicit domain routing failed", got, err)
	}
	unconfigured := netgroupService(t, provider, nil)
	if _, err := unconfigured.Netgroup(t.Context(), "root"); CodeOf(err) != Unsupported {
		t.Fatal("unconfigured domain falsely proved unqualified absence/uniqueness", err)
	}
}

func TestNetgroupFailuresNeverBecomeAbsenceOrPartialSuccess(t *testing.T) {
	for cause, want := range map[error]Code{
		netgroup.ErrTooLarge: TooLarge, netgroup.ErrUnstable: Busy,
		ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("missing source base")): Unavailable,
		ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("denied")):  Denied,
		&ldapattr.MappingError{Attribute: "triple", Kind: ldapattr.ErrInvalidMapping}: InvalidMapping,
		errors.New("outage"): Unavailable,
	} {
		service := netgroupService(t, func(context.Context, string) ([]netgroup.Triple, error) {
			return []netgroup.Triple{{Host: "partial"}}, cause
		})
		if got, err := service.Netgroup(t.Context(), "root"); got != nil || CodeOf(err) != want {
			t.Fatal("provider failure became data/absence", cause, got, err)
		}
	}
	var service *Service
	service = netgroupService(t, func(context.Context, string) ([]netgroup.Triple, error) {
		service.Retire()
		return []netgroup.Triple{{Host: "stale"}}, nil
	})
	if got, err := service.Netgroup(t.Context(), "root"); got != nil || CodeOf(err) != Busy {
		t.Fatal("retired owner published a result", got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := service.Netgroup(ctx, "root"); CodeOf(err) != Cancelled {
		t.Fatal("cancellation lost", err)
	}
	invalid := netgroupService(t, func(context.Context, string) ([]netgroup.Triple, error) {
		return []netgroup.Triple{{Host: "corrupt\x00"}}, nil
	})
	if _, err := invalid.Netgroup(t.Context(), "root"); CodeOf(err) != InvalidMapping {
		t.Fatal("corrupt DTO accepted", err)
	}
}
