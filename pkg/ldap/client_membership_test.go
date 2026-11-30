package ldap

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

const (
	membershipBase = "dc=example,dc=test"
	firstGroupDN   = "cn=first," + membershipBase
	secondGroupDN  = "cn=second," + membershipBase
	securityGroup  = "-2147483646"
)

type membershipExchange struct {
	filter     string
	attributes []string
	entries    []*ber.Packet
	status     uint16
	stall      bool
}

type membershipCase struct {
	name          string
	exchanges     []membershipExchange
	want          []uint32
	wantErr       error
	wantAttribute string
	wantStatus    uint16
}

func TestLegacyClientGetUserGroups(t *testing.T) {
	t.Parallel()

	first := membershipGroup("first", "3002", securityGroup)
	second := membershipGroup("second", "3001", securityGroup)
	threeGroups := func() membershipExchange {
		return membershipUser(membershipUserEntry(firstGroupDN, secondGroupDN, "cn=unvisited,"+membershipBase))
	}
	for _, tc := range []membershipCase{
		{
			name: "ordered posix membership",
			exchanges: []membershipExchange{
				membershipUser(membershipUserEntry(firstGroupDN, "cn=distribution,"+membershipBase,
					"cn=no-posix,"+membershipBase, firstGroupDN, secondGroupDN)),
				membershipByDN("first", first),
				membershipByGID("3002", first),
				membershipByDN("distribution", membershipGroup("distribution", "3003", "2")),
				membershipByDN("no-posix", membershipGroup("no-posix", "", securityGroup)),
				membershipByDN("first", first),
				membershipByDN("second", second),
				membershipByGID("3001", second),
			},
			want: []uint32{3002, 3001},
		},
		{
			name: "no direct membership", exchanges: []membershipExchange{membershipUser(membershipUserEntry())},
			want: []uint32{},
		},
		{
			name: "only filtered membership",
			exchanges: []membershipExchange{
				membershipUser(membershipUserEntry("cn=distribution," + membershipBase)),
				membershipByDN("distribution", membershipGroup("distribution", "3003", "2")),
			},
		},
		{
			name: "user missing", exchanges: []membershipExchange{membershipUser()},
			wantErr: ldapattr.ErrIdentityNotFound, wantAttribute: "sAMAccountName",
		},
		{
			name: "multiple users", exchanges: []membershipExchange{
				membershipUser(membershipUserEntry(firstGroupDN), searchResultEntry("other", "user")),
			},
			wantErr: ldapattr.ErrAmbiguousMapping, wantAttribute: "sAMAccountName",
		},
		{
			name: "ranged direct membership", exchanges: []membershipExchange{
				membershipUser(searchResultEntry("account", "user", testAttribute("memberOf;range=0-1499", firstGroupDN))),
			},
			wantErr: ldapattr.ErrInvalidMapping, wantAttribute: "memberOf",
		},
		{
			name: "user search denied after entry", exchanges: []membershipExchange{
				membershipUser(membershipUserEntry(firstGroupDN)).withStatus(ldap.LDAPResultInsufficientAccessRights),
			},
			wantStatus: ldap.LDAPResultInsufficientAccessRights,
		},
		{
			name: "late group denial",
			exchanges: []membershipExchange{
				threeGroups(), membershipByDN("first", first), membershipByGID("3002", first),
				membershipByDN("second", second).withStatus(ldap.LDAPResultInsufficientAccessRights),
			},
			wantStatus: ldap.LDAPResultInsufficientAccessRights,
		},
		{
			name: "late group missing",
			exchanges: []membershipExchange{
				threeGroups(), membershipByDN("first", first), membershipByGID("3002", first), membershipByDN("second"),
			},
			wantErr: ldapattr.ErrIdentityNotFound, wantAttribute: "memberOf",
		},
		{
			name: "late invalid gid",
			exchanges: []membershipExchange{
				threeGroups(), membershipByDN("first", first), membershipByGID("3002", first),
				membershipByDN("second", membershipGroup("second", "0", securityGroup)),
			},
			wantErr: ldapattr.ErrInvalidMapping, wantAttribute: "gidNumber",
		},
		{
			name: "same gid for different group dns",
			exchanges: []membershipExchange{
				threeGroups(), membershipByDN("first", first), membershipByGID("3002", first),
				membershipByDN("second", membershipGroup("second", "3002", securityGroup)),
			},
			wantErr: ldapattr.ErrAmbiguousMapping, wantAttribute: "gidNumber",
		},
		{
			name: "reverse gid resolves a different group",
			exchanges: []membershipExchange{
				threeGroups(), membershipByDN("first", first), membershipByGID("3002", first), membershipByDN("second", second),
				membershipByGID("3001", membershipGroup("unrelated", "3001", securityGroup)),
			},
			wantErr: ldapattr.ErrAmbiguousMapping, wantAttribute: "gidNumber",
		},
		{
			name: "reverse gid times out after entry",
			exchanges: []membershipExchange{
				threeGroups(), membershipByDN("first", first), membershipByGID("3002", first), membershipByDN("second", second),
				{
					filter: "(&(objectClass=group)(gidNumber=3001))", attributes: []string{"gidNumber", "objectSid"},
					entries: []*ber.Packet{second}, stall: true,
				},
			},
			wantErr: context.DeadlineExceeded,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				runMembershipCase(t, tc)
			})
		})
	}
}

func runMembershipCase(t *testing.T, tc membershipCase) {
	t.Helper()
	conn, peer := searchTestConnection(t)
	client := NewClient(nil, &mockConnProvider{conn: conn, baseDN: membershipBase})
	type result struct {
		gids []uint32
		err  error
	}
	done := make(chan result, 1)
	go func() {
		gids, err := client.GetUserGroups("a*lice")
		done <- result{gids: gids, err: err}
	}()
	start := time.Now()
	for _, exchange := range tc.exchanges {
		id := expectUnpagedSearch(t, peer, &ldap.SearchRequest{
			BaseDN: membershipBase, Filter: exchange.filter, Attributes: exchange.attributes,
		})
		if err := peer.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		for _, entry := range exchange.entries {
			writeSearchTestPacket(t, peer, id, entry)
		}
		if !exchange.stall {
			writeSearchTestDone(t, peer, id, exchange.status)
		}
	}
	got := <-done
	if errors.Is(tc.wantErr, context.DeadlineExceeded) && time.Since(start) != 30*time.Second {
		t.Errorf("membership expired after %v, want 30s", time.Since(start))
	}
	tc.check(t, got.gids, got.err)
	assertNoMoreSearchTraffic(t, peer)
}

func (tc membershipCase) check(t *testing.T, gids []uint32, err error) {
	t.Helper()
	switch {
	case tc.wantStatus != ldap.LDAPResultSuccess:
		status, ok := errors.AsType[*ldap.Error](err)
		if !ok || status.ResultCode != tc.wantStatus {
			t.Errorf("membership error = %v, want LDAP result %d", err, tc.wantStatus)
		}
	case tc.wantErr != nil:
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("membership error = %v, want %v", err, tc.wantErr)
		}
		if tc.wantAttribute != "" {
			mapping, ok := errors.AsType[*ldapattr.MappingError](err)
			if !ok || mapping.Attribute != tc.wantAttribute {
				t.Errorf("membership error = %v, want mapping error for %q", err, tc.wantAttribute)
			}
		}
	default:
		if err != nil || !slices.Equal(gids, tc.want) || (gids == nil) != (tc.want == nil) {
			t.Errorf("membership = %#v, %v; want %#v, nil", gids, err, tc.want)
		}
		return
	}
	if gids != nil {
		t.Errorf("failed membership returned %#v, want nil", gids)
	}
}

func membershipUser(entries ...*ber.Packet) membershipExchange {
	return membershipExchange{
		filter: `(&(objectClass=user)(sAMAccountName=a\2alice))`, attributes: []string{"memberOf"}, entries: entries,
	}
}

func (e membershipExchange) withStatus(status uint16) membershipExchange {
	e.status = status
	return e
}

func membershipUserEntry(dns ...string) *ber.Packet {
	if len(dns) == 0 {
		return searchResultEntry("account", "user")
	}
	return searchResultEntry("account", "user", &ldap.EntryAttribute{Name: "memberOf", Values: dns})
}

func membershipByDN(cn string, entries ...*ber.Packet) membershipExchange {
	return membershipExchange{
		filter:     fmt.Sprintf("(distinguishedName=cn=%s,%s)", cn, membershipBase),
		attributes: []string{"gidNumber", "groupType"}, entries: entries,
	}
}

func membershipByGID(gid string, entries ...*ber.Packet) membershipExchange {
	return membershipExchange{
		filter:     "(&(objectClass=group)(gidNumber=" + gid + "))",
		attributes: []string{"gidNumber", "objectSid"}, entries: entries,
	}
}

func membershipGroup(cn, gid, groupType string) *ber.Packet {
	attrs := []*ldap.EntryAttribute{testAttribute("groupType", groupType)}
	if gid != "" {
		attrs = append(attrs, testAttribute("gidNumber", gid))
	}
	return searchResultEntry(cn, "group", attrs...)
}
