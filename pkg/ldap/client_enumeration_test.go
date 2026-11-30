package ldap

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func TestLegacyClientListUsers(t *testing.T) {
	t.Parallel()

	testLegacyEnumeration(t, enumerationSpec[UserInfo]{
		list: Client.ListUsers, class: "user", idAttr: "uidNumber",
		filter: "(&(objectClass=user)(uidNumber=*))",
		attributes: []string{
			"sAMAccountName", "uidNumber", "gidNumber", "gecos", "homeDirectory", "unixHomeDirectory",
			"loginShell", "objectSid", "cn", "displayName", "distinguishedName", "objectClass", "objectCategory",
		},
		extra: []enumerationCase{
			{
				name:    "omit a user with no primary gid",
				row:     enumerationRow{name: "missing-gid", id: "2002", omitPrimaryGID: true},
				wantIDs: []uint32{2001},
			},
			{
				name:    "invalid primary gid rejects the entire list",
				row:     enumerationRow{name: "bad-gid", id: "2002", extra: testAttribute("gidNumber", "0"), omitPrimaryGID: true},
				wantErr: ldapattr.ErrInvalidMapping, wantAttribute: "gidNumber",
			},
			{
				name:    "omit a computer account",
				row:     enumerationRow{name: "host$", id: "2002", class: "computer"},
				wantIDs: []uint32{2001},
			},
			{
				name:    "duplicate binary sid is rejected before filtering a computer account",
				row:     enumerationRow{name: "host$", id: "2002", class: "computer", sid: enumerationBinarySID(2001)},
				wantErr: ldapattr.ErrAmbiguousMapping, wantAttribute: "objectSid",
			},
		},
		project: func(t *testing.T, row *UserInfo, name string) uint32 {
			t.Helper()
			if row.Username != name || row.GID != 3001 {
				t.Errorf("unexpected user projection: %+v", row)
			}
			return row.UID
		},
	})
}

func TestLegacyClientListGroups(t *testing.T) {
	t.Parallel()

	testLegacyEnumeration(t, enumerationSpec[GroupInfo]{
		list: Client.ListGroups, class: "group", idAttr: "gidNumber",
		filter:     "(&(objectClass=group)(gidNumber=*))",
		attributes: []string{"sAMAccountName", "gidNumber", "objectSid", "member", "memberUid", "msSFU30MemberUid", "distinguishedName"},
		extra: []enumerationCase{
			{
				name:    "reject incomplete membership",
				row:     enumerationRow{name: "ranged", id: "2002", extra: testAttribute("member;range=0-1499", "cn=account")},
				wantErr: ldapattr.ErrInvalidMapping, wantAttribute: "member",
			},
			{
				name:    "reject an invalid first row without returning the valid second row",
				first:   enumerationRow{name: "first", id: "0"},
				row:     enumerationRow{name: "second", id: "2002"},
				wantErr: ldapattr.ErrInvalidMapping, wantAttribute: "gidNumber",
			},
			{
				name:    "accept a single group without a sid",
				first:   enumerationRow{name: "first", id: "2001", omitSID: true},
				wantIDs: []uint32{2001},
			},
			{
				name:    "reject duplicate sid after a row without a sid",
				first:   enumerationRow{name: "first", id: "2001", omitSID: true},
				row:     enumerationRow{name: "second", id: "2002", sid: enumerationBinarySID(2002)},
				third:   enumerationRow{name: "third", id: "2003", sid: "S-1-5-21-1-2-3-2002"},
				wantErr: ldapattr.ErrAmbiguousMapping, wantAttribute: "objectSid",
			},
		},
		project: func(t *testing.T, row *GroupInfo, name string) uint32 {
			t.Helper()
			if row.Name != name || !slices.Equal(row.Members, []string{"cn=account,dc=example,dc=test"}) {
				t.Errorf("unexpected group projection: %+v", row)
			}
			return row.GID
		},
	})
}

type enumerationSpec[T any] struct {
	list                  func(Client) ([]*T, error)
	class, idAttr, filter string
	attributes            []string
	extra                 []enumerationCase
	project               func(*testing.T, *T, string) uint32
}

type enumerationCase struct {
	name          string
	first         enumerationRow
	row           enumerationRow
	third         enumerationRow
	wantIDs       []uint32
	wantErr       error
	wantAttribute string
	empty         bool
	status        uint16
}

type enumerationRow struct {
	name, id, class, sid string
	omitPrimaryGID       bool
	omitSID              bool
	extra                *ldap.EntryAttribute
}

func testLegacyEnumeration[T any](t *testing.T, spec enumerationSpec[T]) {
	t.Helper()
	cases := []enumerationCase{
		{name: "ordered result", row: enumerationRow{name: "second", id: "2000"}, wantIDs: []uint32{2001, 2000}},
		{name: "successful empty result", empty: true, wantIDs: []uint32{}},
		{
			name: "invalid posix id", row: enumerationRow{name: "invalid", id: "4294967296"},
			wantErr: ldapattr.ErrInvalidMapping, wantAttribute: spec.idAttr,
		},
		{
			name: "duplicate posix id", row: enumerationRow{name: "duplicate", id: "2001"},
			wantErr: ldapattr.ErrAmbiguousMapping, wantAttribute: spec.idAttr,
		},
		{
			name: "duplicate sid", row: enumerationRow{name: "duplicate", id: "2002", sid: "S-1-5-21-1-2-3-2001"},
			wantErr: ldapattr.ErrAmbiguousMapping, wantAttribute: "objectSid",
		},
		{
			name: "invalid sid", row: enumerationRow{name: "invalid-sid", id: "2002", sid: "not-a-sid"},
			wantErr: ldapattr.ErrInvalidMapping, wantAttribute: "objectSid",
		},
		{name: "denial after a valid row", status: ldap.LDAPResultInsufficientAccessRights},
		{name: "server size limit after a valid row", status: ldap.LDAPResultSizeLimitExceeded},
		{name: "deadline after a valid row", wantErr: context.DeadlineExceeded},
	}
	for _, tc := range append(cases, spec.extra...) {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				runEnumerationCase(t, spec, tc)
			})
		})
	}
}

func runEnumerationCase[T any](t *testing.T, spec enumerationSpec[T], tc enumerationCase) {
	t.Helper()
	const base = "dc=example,dc=test"
	conn, peer := searchTestConnection(t)
	client := NewClient(nil, &mockConnProvider{conn: conn, baseDN: base, pageSize: 1})
	type result struct {
		rows []*T
		err  error
	}
	done := make(chan result, 1)
	go func() {
		rows, err := spec.list(client)
		done <- result{rows: rows, err: err}
	}()
	id := expectUnpagedSearch(t, peer, &ldap.SearchRequest{
		BaseDN: base, Filter: spec.filter, Attributes: spec.attributes,
	})
	if err := peer.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if !tc.empty {
		first := tc.first
		if first.name == "" {
			first = enumerationRow{name: "first", id: "2001", sid: "S-1-5-21-1-2-3-2001"}
		}
		writeSearchTestPacket(t, peer, id, spec.entry(first))
	}
	if tc.row.name != "" {
		writeSearchTestPacket(t, peer, id, spec.entry(tc.row))
	}
	if tc.third.name != "" {
		writeSearchTestPacket(t, peer, id, spec.entry(tc.third))
	}
	if !errors.Is(tc.wantErr, context.DeadlineExceeded) {
		writeSearchTestDone(t, peer, id, tc.status)
	}
	got := <-done
	checkEnumeration(t, spec, tc, got.rows, got.err)
	assertNoMoreSearchTraffic(t, peer)
}

func checkEnumeration[T any](t *testing.T, spec enumerationSpec[T], tc enumerationCase, rows []*T, err error) {
	t.Helper()
	switch {
	case tc.status != ldap.LDAPResultSuccess:
		status, ok := errors.AsType[*ldap.Error](err)
		if !ok || status.ResultCode != tc.status {
			t.Errorf("enumeration error = %v, want LDAP result %d", err, tc.status)
		}
	case tc.wantErr != nil:
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("enumeration error = %v, want %v", err, tc.wantErr)
		}
		if tc.wantAttribute != "" {
			mapping, ok := errors.AsType[*ldapattr.MappingError](err)
			if !ok || mapping.Attribute != tc.wantAttribute {
				t.Errorf("enumeration error = %v, want mapping error for %q", err, tc.wantAttribute)
			}
		}
	default:
		if err != nil || rows == nil || len(rows) != len(tc.wantIDs) {
			t.Fatalf("enumeration = %v, %v; want non-nil list of %d rows", rows, err, len(tc.wantIDs))
		}
		wantNames := [...]string{"first", tc.row.name}
		for i, row := range rows {
			if row == nil {
				t.Fatalf("row %d is nil", i)
			}
			if gotID := spec.project(t, row, wantNames[i]); gotID != tc.wantIDs[i] {
				t.Errorf("row %d id = %d, want %d", i, gotID, tc.wantIDs[i])
			}
		}
		return
	}
	if rows != nil {
		t.Errorf("failed enumeration returned %d rows (want nil)", len(rows))
	}
}

func (s enumerationSpec[T]) entry(row enumerationRow) *ber.Packet {
	class := s.class
	if row.class != "" {
		class = row.class
	}
	sid := row.sid
	if sid == "" {
		// SID identity is independent of the POSIX ID to isolate duplicate-ID failures.
		sid = "S-1-5-21-5-7-6-2002"
	}
	attrs := []*ldap.EntryAttribute{
		testAttribute("sAMAccountName", row.name), testAttribute(s.idAttr, row.id),
	}
	if !row.omitSID {
		attrs = append(attrs, testAttribute("objectSid", sid))
	}
	if s.class == "user" && !row.omitPrimaryGID {
		attrs = append(attrs, testAttribute("gidNumber", "3001"))
	}
	if s.class == "group" && row.extra == nil {
		attrs = append(attrs, testAttribute("member", "cn=account,dc=example,dc=test"))
	}
	if row.extra != nil {
		attrs = append(attrs, row.extra)
	}
	return searchResultEntry(row.name, class, attrs...)
}

func testAttribute(name, value string) *ldap.EntryAttribute {
	return &ldap.EntryAttribute{Name: name, Values: []string{value}}
}

func enumerationBinarySID(id uint32) string {
	sid := [28]byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3}
	binary.LittleEndian.PutUint32(sid[24:], id)
	return string(sid[:])
}
