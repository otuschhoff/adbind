package domain

import (
	"context"
	"encoding/binary"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

const (
	nativeMemberSID  = "S-1-5-21-5-7-6-1001"
	nativeMemberBase = "DC=example,DC=test"
)

func nativeTokenEntry(tokens ...string) *ldap.Entry {
	return ldap.NewEntry("CN=alice,"+nativeMemberBase, map[string][]string{
		"objectClass": {"top", "person", "user"}, "objectSid": {nativeMemberSID},
		"primaryGroupID": {"513"}, "tokenGroups": tokens,
	})
}

func TestNativeTokenUsesComputedNestedMembershipAndWindowsPrimaryRID(t *testing.T) {
	foreign := "S-1-5-21-3-6-5-2002"
	nested := "S-1-5-21-5-7-6-2003"
	entry := nativeTokenEntry(nested, foreign, nativeMemberSID, nested, "S-1-5-21-5-7-6-513")
	entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "gidNumber", Values: []string{"99001"}})
	var requests []*ldap.SearchRequest
	result, err := readNativeUserToken(t.Context(), nativeMemberBase, nativeMemberSID,
		func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
			requests = append(requests, request)
			return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
		})
	want := []string{nativeMemberSID, "S-1-5-21-5-7-6-513", nested, foreign}
	if err != nil || !slices.Equal(result, want) {
		t.Fatalf("computed token, primary RID or nested groups lost: %v %v", result, err)
	}
	if len(requests) != 2 || requests[0].BaseDN != nativeMemberBase ||
		requests[0].Scope != ldap.ScopeWholeSubtree || requests[1].BaseDN != entry.DN ||
		requests[1].Scope != ldap.ScopeBaseObject ||
		!slices.Contains(requests[1].Attributes, "primaryGroupID") ||
		!slices.Contains(requests[1].Attributes, "tokenGroups") ||
		slices.Contains(requests[1].Attributes, "memberOf") {
		t.Fatalf("membership was not computed at the exact user base: %+v", requests)
	}
	result[0] = "private"
	if entry.GetAttributeValue("objectSid") != nativeMemberSID {
		t.Fatal("returned token aliases source entry")
	}
}

func TestNativeTokenRejectsPartialMalformedAndForeignSourceResults(t *testing.T) {
	cause := errors.New("computed token unavailable")
	for _, failure := range []string{
		"first-error", "second-error", "nil", "absent", "duplicate", "nil-entry",
		"foreign-sid", "foreign-dn", "outside-domain", "wrong-class", "computer",
		"missing-primary", "duplicate-primary", "bad-primary", "zero-primary", "overflow-primary",
		"missing-token", "bad-token", "ranged-token", "self-primary",
	} {
		t.Run(failure, func(t *testing.T) {
			calls := 0
			result, err := readNativeUserToken(t.Context(), nativeMemberBase, nativeMemberSID,
				func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
					calls++
					entry := nativeTokenEntry("S-1-5-21-5-7-6-2001")
					response := &ldap.SearchResult{Entries: []*ldap.Entry{entry}}
					if calls == 1 {
						if failure == "first-error" {
							return response, cause
						}
						return response, nil
					}
					switch failure {
					case "second-error":
						return response, cause
					case "nil":
						return nil, nil
					case "absent":
						response.Entries = nil
					case "duplicate":
						response.Entries = append(response.Entries, entry)
					case "nil-entry":
						response.Entries[0] = nil
					case "foreign-sid":
						entry.GetAttributeValues("objectSid")[0] = "S-1-5-21-5-7-6-1002"
					case "foreign-dn":
						entry.DN = "CN=bob," + nativeMemberBase
					case "outside-domain":
						entry.DN = "CN=alice,DC=foreign,DC=test"
					case "wrong-class":
						entry.GetAttributeValues("objectClass")[2] = "group"
					case "computer":
						entry.GetAttributeValues("objectClass")[0] = "computer"
					case "missing-primary":
						for i, attr := range entry.Attributes {
							if attr.Name == "primaryGroupID" {
								entry.Attributes = append(entry.Attributes[:i], entry.Attributes[i+1:]...)
								break
							}
						}
					case "duplicate-primary":
						entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "PRIMARYGROUPID", Values: []string{"513"}})
					case "bad-primary":
						entry.GetAttributeValues("primaryGroupID")[0] = "+513"
					case "zero-primary":
						entry.GetAttributeValues("primaryGroupID")[0] = "0"
					case "overflow-primary":
						entry.GetAttributeValues("primaryGroupID")[0] = "4294967296"
					case "self-primary":
						entry.GetAttributeValues("primaryGroupID")[0] = "1001"
					case "missing-token":
						for i, attr := range entry.Attributes {
							if attr.Name == "tokenGroups" {
								entry.Attributes = append(entry.Attributes[:i], entry.Attributes[i+1:]...)
								break
							}
						}
					case "bad-token":
						for _, attr := range entry.Attributes {
							if attr.Name == "tokenGroups" {
								attr.Values, attr.ByteValues = []string{"malformed"}, [][]byte{[]byte("malformed")}
							}
						}
					case "ranged-token":
						entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "tokenGroups;range=0-1499", Values: []string{"S-1-5-21-5-7-6-2002"}})
					}
					return response, nil
				})
			if result != nil || err == nil {
				t.Fatalf("partial/foreign token accepted: %v %v", result, err)
			}
			if strings.HasSuffix(failure, "-error") && !errors.Is(err, cause) {
				t.Fatalf("provider failure was hidden: %v", err)
			}
		})
	}
}

func TestNativeTokenCancellationEmptyComputedAttributeAndBounds(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	calls := 0
	tokenPage := func() *ldap.SearchResult {
		calls++
		return &ldap.SearchResult{Entries: []*ldap.Entry{nativeTokenEntry()}}
	}
	search := func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		return tokenPage(), nil
	}
	if got, err := readNativeUserToken(ctx, nativeMemberBase, nativeMemberSID, search); got != nil || !errors.Is(err, context.Canceled) || calls != 0 {
		t.Fatalf("cancelled token read reached provider: %v %v calls=%d", got, err, calls)
	}
	ctx, cancel = context.WithCancel(t.Context())
	midReadCalls := 0
	if got, err := readNativeUserToken(ctx, nativeMemberBase, nativeMemberSID, func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		midReadCalls++
		cancel()
		return tokenPage(), nil
	}); got != nil || !errors.Is(err, context.Canceled) || midReadCalls != 1 {
		t.Fatalf("cancelled user lookup continued token expansion: %v %v calls=%d", got, err, midReadCalls)
	}
	got, err := readNativeUserToken(t.Context(), nativeMemberBase, nativeMemberSID, search)
	if err != nil || !reflect.DeepEqual(got, []string{nativeMemberSID, "S-1-5-21-5-7-6-513"}) {
		t.Fatalf("explicit empty computed attribute lost primary/user: %v %v", got, err)
	}
	for _, count := range []int{maxNativeMembershipSIDs - 2, maxNativeMembershipSIDs - 1} {
		tokens := make([]string, count)
		for i := range tokens {
			tokens[i] = "S-1-5-21-5-7-6-" + strconv.Itoa(10000+i)
		}
		search := func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
			return &ldap.SearchResult{Entries: []*ldap.Entry{nativeTokenEntry(tokens...)}}, nil
		}
		got, err := readNativeUserToken(t.Context(), nativeMemberBase, nativeMemberSID, search)
		if count == maxNativeMembershipSIDs-2 {
			if err != nil || len(got) != maxNativeMembershipSIDs {
				t.Fatalf("exact token bound failed: %d %v", len(got), err)
			}
		} else if got != nil || identityquery.CodeOf(err) != identityquery.TooLarge {
			t.Fatalf("oversized token produced partial result: %v %v", got, err)
		}
	}
}

func TestNativeTokenCanonicalizesAndDeduplicatesBinaryNestedSIDs(t *testing.T) {
	raw := make([]byte, 28)
	copy(raw, []byte{1, 5, 0, 0, 0, 0, 0, 5})
	for i, value := range []uint32{21, 5, 7, 6, 2003} {
		binary.LittleEndian.PutUint32(raw[8+i*4:], value)
	}
	entry := nativeTokenEntry()
	for _, attr := range entry.Attributes {
		if attr.Name == "tokenGroups" {
			attr.Values, attr.ByteValues = nil, [][]byte{raw, raw}
		}
	}
	got, err := readNativeUserToken(t.Context(), nativeMemberBase, nativeMemberSID, func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
	})
	if err != nil || !slices.Equal(got, []string{nativeMemberSID, "S-1-5-21-5-7-6-513", "S-1-5-21-5-7-6-2003"}) {
		t.Fatalf("binary token SID decoding/deduplication: %v %v", got, err)
	}
}

func TestNativeTokenNeverPromotesCachedMemberOfOrPOSIXPrimary(t *testing.T) {
	entry := posixEntry("alice", "user", "1001", "99001", nativeMemberSID)
	entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "memberOf", Values: []string{"CN=group," + nativeMemberBase}})
	d := identityDomain(t, entry)
	for _, domainOnly := range []bool{false, true} {
		if got, err := d.NativeUserSIDs(nativeMemberSID, domainOnly); got != nil || err == nil {
			t.Fatalf("unavailable computed token became cached/primary-only success: %v %v", got, err)
		}
	}
	if got, err := d.NativeUserSIDs("malformed", true); got != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("invalid token input accepted: %v %v", got, err)
	}
}
