package ldap

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

const pointBase = "dc=example,dc=test"

type pointIdentity struct {
	name, sid, dn string
	id, gid       uint32
	present       bool
}

type pointRead struct {
	name      string
	call      func(Client) (pointIdentity, error)
	requests  []ldap.SearchRequest
	entries   pointEntries
	want      pointIdentity
	lookupKey string
}

type pointEntries struct {
	cn, class, name, sid, uid, gid string
}

func (e pointEntries) row(replace, value string) *ber.Packet {
	attrs := []*ldap.EntryAttribute{
		testAttribute("sAMAccountName", e.name), testAttribute("gidNumber", e.gid),
	}
	if e.uid != "" {
		attrs = append(attrs, testAttribute("uidNumber", e.uid))
	}
	if replace != "objectSid" || value != "" {
		attrs = append(attrs, testAttribute("objectSid", e.sid))
	}
	for _, attribute := range attrs {
		if attribute.Name == replace {
			attribute.Values[0] = value
		}
	}
	return searchResultEntry(e.cn, e.class, attrs...)
}

func (e pointEntries) idAttribute() string {
	if e.class == "user" {
		return "uidNumber"
	}
	return "gidNumber"
}

func (e pointEntries) inverseRow(cn string) *ber.Packet {
	id := e.gid
	if e.class == "user" {
		id = e.uid
	}
	return searchResultEntry(cn, e.class, testAttribute(e.idAttribute(), id), testAttribute("objectSid", e.sid))
}

func TestLegacyClientPointReads(t *testing.T) {
	t.Parallel()

	const (
		sid       = "S-1-5-42"
		binarySID = "\x01\x01\x00\x00\x00\x00\x00\x05\x2a\x00\x00\x00"
		groupSID  = "S-1-5-43"
	)
	user := pointEntries{cn: "alice", class: "user", name: "a*lice", sid: binarySID, uid: "1001", gid: "3001"}
	group := pointEntries{cn: "team", class: "group", name: "t*eam", sid: groupSID, gid: "3001"}
	wantUser := pointIdentity{name: "a*lice", sid: sid, dn: "cn=alice," + pointBase, id: 1001, gid: 3001, present: true}
	wantGroup := pointIdentity{name: "t*eam", sid: groupSID, dn: "cn=team," + pointBase, gid: 3001, present: true}
	userAttrs := []string{
		"sAMAccountName", "uidNumber", "gidNumber", "gecos", "homeDirectory", "unixHomeDirectory",
		"loginShell", "objectSid", "cn", "displayName",
	}
	userNameAttrs := append(append([]string{}, userAttrs...), "distinguishedName")
	groupAttrs := []string{"sAMAccountName", "gidNumber", "objectSid", "member", "memberUid", "msSFU30MemberUid", "distinguishedName"}
	const (
		uidFilter      = "(&(objectClass=user)(uidNumber=1001))"
		gidFilter      = "(&(objectClass=group)(gidNumber=3001))"
		userSIDFilter  = "(&(objectClass=user)(objectSid=" + sid + "))"
		groupSIDFilter = "(&(objectClass=group)(objectSid=" + groupSID + "))"
	)
	userReverseID := pointRequest(uidFilter, "uidNumber", "objectSid")
	userReverseSID := pointRequest(userSIDFilter, "uidNumber", "objectSid")
	groupReverseID := pointRequest(gidFilter, "gidNumber", "objectSid")
	groupReverseSID := pointRequest(groupSIDFilter, "gidNumber", "objectSid")

	for _, read := range []pointRead{
		{
			name: "user by name", lookupKey: "sAMAccountName", entries: user, want: wantUser,
			call: func(c Client) (pointIdentity, error) { return userPointResult(c.GetUserByName("a*lice")) },
			requests: []ldap.SearchRequest{
				pointRequest(`(&(objectClass=user)(sAMAccountName=a\2alice))`, userNameAttrs...),
				userReverseID, userReverseSID,
			},
		},
		{
			name: "user by uid", lookupKey: "uidNumber", entries: user, want: wantUser,
			call: func(c Client) (pointIdentity, error) { return userPointResult(c.GetUserByUID(1001)) },
			requests: []ldap.SearchRequest{
				pointRequest(uidFilter, userNameAttrs...), userReverseSID,
			},
		},
		{
			name: "user by sid", lookupKey: "objectSid", entries: user, want: wantUser,
			call: func(c Client) (pointIdentity, error) {
				return userPointResult(c.GetUserBySID(binarySID))
			},
			requests: []ldap.SearchRequest{
				pointRequest(userSIDFilter, userAttrs...), userReverseID, userReverseSID,
			},
		},
		{
			name: "group by name", lookupKey: "sAMAccountName", entries: group, want: wantGroup,
			call: func(c Client) (pointIdentity, error) { return groupPointResult(c.GetGroupByName("t*eam")) },
			requests: []ldap.SearchRequest{
				pointRequest(`(&(objectClass=group)(sAMAccountName=t\2aeam))`, groupAttrs...),
				groupReverseID, groupReverseSID,
			},
		},
		{
			name: "group by gid", lookupKey: "gidNumber", entries: group, want: wantGroup,
			call: func(c Client) (pointIdentity, error) { return groupPointResult(c.GetGroupByGID(3001)) },
			requests: []ldap.SearchRequest{
				pointRequest(gidFilter, groupAttrs...), groupReverseSID,
			},
		},
	} {
		t.Run(read.name, func(t *testing.T) { testPointRead(t, read) })
	}
}

type pointCase struct {
	name       string
	searches   int
	lastRows   []*ber.Packet
	lastStatus uint16
	want       pointIdentity
	wantErr    error
	attribute  string
}

func testPointRead(t *testing.T, read pointRead) {
	t.Helper()
	primary := read.entries.row("", "")
	inverse := read.entries.inverseRow(read.entries.cn)
	idAttribute := read.entries.idAttribute()
	wrongLookupValue := map[string]string{
		"sAMAccountName": "someone else", "uidNumber": "1002", "gidNumber": "3002", "objectSid": "S-1-5-44",
	}[read.lookupKey]
	cases := []pointCase{
		{name: "success", searches: len(read.requests), lastRows: []*ber.Packet{inverse}, want: read.want},
		{name: "not found", searches: 1, wantErr: ldapattr.ErrIdentityNotFound, attribute: read.lookupKey},
		{
			name: "ambiguous", searches: 1, lastRows: []*ber.Packet{primary, primary},
			wantErr: ldapattr.ErrAmbiguousMapping, attribute: read.lookupKey,
		},
		{
			name: "entry does not match lookup key", searches: 1,
			lastRows: []*ber.Packet{read.entries.row(read.lookupKey, wrongLookupValue)},
			wantErr:  ldapattr.ErrInvalidMapping, attribute: read.lookupKey,
		},
		{
			name: "invalid POSIX ID", searches: 1, lastRows: []*ber.Packet{read.entries.row(idAttribute, "4294967295")},
			wantErr: ldapattr.ErrInvalidMapping, attribute: idAttribute,
		},
		{
			name: "invalid SID", searches: 1, lastRows: []*ber.Packet{read.entries.row("objectSid", "not-a-sid")},
			wantErr: ldapattr.ErrInvalidMapping, attribute: "objectSid",
		},
		{
			name: "initial denial after entry", searches: 1, lastRows: []*ber.Packet{primary},
			lastStatus: ldap.LDAPResultInsufficientAccessRights,
		},
		{name: "initial deadline after entry", searches: 1, lastRows: []*ber.Packet{primary}, wantErr: context.DeadlineExceeded},
		{name: "missing inverse", searches: 2, wantErr: ldapattr.ErrIdentityNotFound, attribute: idAttribute},
		{
			name: "conflicting final inverse DN", searches: len(read.requests),
			lastRows: []*ber.Packet{read.entries.inverseRow("other")},
			wantErr:  ldapattr.ErrAmbiguousMapping, attribute: idAttribute,
		},
		{
			name: "inverse check denied after entry", searches: 2, lastRows: []*ber.Packet{inverse},
			lastStatus: ldap.LDAPResultInsufficientAccessRights,
		},
		{
			name: "inverse check times out after entry", searches: 2, lastRows: []*ber.Packet{inverse},
			wantErr: context.DeadlineExceeded,
		},
	}
	if read.lookupKey == idAttribute {
		withoutSID := read.want
		withoutSID.sid = ""
		cases = append(cases, pointCase{
			name: "numeric lookup without SID", searches: 1,
			lastRows: []*ber.Packet{read.entries.row("objectSid", "")}, want: withoutSID,
		})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				runPointRead(t, read, tc)
			})
		})
	}
}

func TestLegacyClientRejectsInvalidPointKeys(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, attribute string
		call            func(Client) (pointIdentity, error)
	}{
		{"reserved UID", "uidNumber", func(c Client) (pointIdentity, error) { return userPointResult(c.GetUserByUID(0)) }},
		{"reserved GID", "gidNumber", func(c Client) (pointIdentity, error) { return groupPointResult(c.GetGroupByGID(1<<32 - 1)) }},
		{"malformed SID", "objectSid", func(c Client) (pointIdentity, error) { return userPointResult(c.GetUserBySID("S-1-5-x")) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				runPointRead(t, pointRead{call: tc.call}, pointCase{
					wantErr: ldapattr.ErrInvalidMapping, attribute: tc.attribute,
				})
			})
		})
	}
}

func runPointRead(t *testing.T, read pointRead, tc pointCase) {
	t.Helper()
	conn, peer := searchTestConnection(t)
	client := NewClient(nil, &mockConnProvider{conn: conn, baseDN: pointBase})
	type result struct {
		identity pointIdentity
		err      error
	}
	done := make(chan result, 1)
	deadlineCase := errors.Is(tc.wantErr, context.DeadlineExceeded)
	var lastSearch time.Time
	go func() {
		identity, err := read.call(client)
		done <- result{identity: identity, err: err}
	}()
	for i, req := range read.requests[:tc.searches] {
		id := expectUnpagedSearch(t, peer, &req)
		lastSearch = time.Now()
		if deadlineCase && i+1 < tc.searches {
			// Distinguish a fresh search budget from a deadline shared with the initial lookup.
			time.Sleep(time.Second)
		}
		if err := peer.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if i+1 < tc.searches {
			row := read.entries.row("", "")
			if i != 0 {
				row = read.entries.inverseRow(read.entries.cn)
			}
			writeSearchTestPacket(t, peer, id, row)
			writeSearchTestDone(t, peer, id, ldap.LDAPResultSuccess)
			continue
		}
		for _, row := range tc.lastRows {
			writeSearchTestPacket(t, peer, id, row)
		}
		if !deadlineCase {
			writeSearchTestDone(t, peer, id, tc.lastStatus)
		}
	}
	got := <-done
	if deadlineCase && time.Since(lastSearch) != 30*time.Second {
		t.Errorf("final point-read search expired after %v, want 30s", time.Since(lastSearch))
	}
	if got.identity != tc.want {
		t.Errorf("point read identity = %+v, want %+v", got.identity, tc.want)
	}
	tc.checkError(t, got.err)
	assertNoMoreSearchTraffic(t, peer)
}

func (tc pointCase) checkError(t *testing.T, err error) {
	t.Helper()
	if tc.lastStatus != ldap.LDAPResultSuccess {
		status, ok := errors.AsType[*ldap.Error](err)
		if !ok || status.ResultCode != tc.lastStatus {
			t.Errorf("point read error = %v, want LDAP result %d", err, tc.lastStatus)
		}
		return
	}
	if !errors.Is(err, tc.wantErr) {
		t.Errorf("point read error = %v, want %v", err, tc.wantErr)
	}
	if tc.attribute != "" {
		mapping, ok := errors.AsType[*ldapattr.MappingError](err)
		if !ok || mapping.Attribute != tc.attribute {
			t.Errorf("point read error = %v, want mapping error for %q", err, tc.attribute)
		}
	}
}

func pointRequest(filter string, attrs ...string) ldap.SearchRequest {
	return ldap.SearchRequest{BaseDN: pointBase, Filter: filter, Attributes: attrs}
}

func userPointResult(user *UserInfo, err error) (pointIdentity, error) {
	if user == nil {
		return pointIdentity{}, err
	}
	return pointIdentity{name: user.Username, sid: user.SID, dn: user.DN, id: user.UID, gid: user.GID, present: true}, err
}

func groupPointResult(group *GroupInfo, err error) (pointIdentity, error) {
	if group == nil {
		return pointIdentity{}, err
	}
	return pointIdentity{name: group.Name, sid: group.SID, dn: group.DN, gid: group.GID, present: true}, err
}
