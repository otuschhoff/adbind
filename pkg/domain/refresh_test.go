package domain

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	bolterrors "go.etcd.io/bbolt/errors"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/ldap/v3"
)

func TestRefreshDeltaDoesNotRenewFullSnapshotAge(t *testing.T) {
	stores := new(persist.Owner)
	store, initErr := stores.Open(t.TempDir())
	if initErr != nil {
		t.Fatal(initErr)
	}
	t.Cleanup(func() {
		if err := stores.Close(); err != nil {
			t.Error(err)
		}
	})
	domain, err := New(nil, Config{CacheWriter: ldapcache.Writer{State: ldapcache.NewState(nil, stores)}, DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	host := "dc.example.test"
	key := checkpointPrefix + domain.dnsDomain + ":" + host + ":" + strings.ToLower(domain.baseDN)
	initialFull := time.Now().UTC().Add(-ldapcache.DefaultPolicy().TTL / 2)
	checkpoint := refreshCheckpoint{2, host, domain.baseDN, hex.EncodeToString([]byte("inv")), 1, initialFull}
	if checkpointErr := store.SetCBOR(key, checkpoint); checkpointErr != nil {
		t.Fatal(checkpointErr)
	}
	highest, fullExpected := 2, false
	search := func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if request.BaseDN == "" {
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{"highestCommittedUSN": {fmt.Sprint(highest)}, "defaultNamingContext": {domain.baseDN}, "invocationId": {"inv"}})}}, nil
		}
		if strings.Contains(request.Filter, "uSNChanged>=0") != fullExpected {
			t.Fatalf("incorrect refresh mode: %s", request.Filter)
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=alice,"+domain.baseDN, map[string][]string{"objectClass": {"user"}, "sAMAccountName": {"alice"}, "uSNChanged": {fmt.Sprint(highest)}})}, Controls: []ldap.Control{ldap.NewControlPaging(500)}}, nil
	}
	if err := domain.refreshWithSearcher(context.Background(), host, search, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetCBOR(key, &checkpoint); err != nil {
		t.Fatal(err)
	}
	if !checkpoint.LastFullAt.Equal(initialFull) || checkpoint.USN != 2 {
		t.Fatal("delta renewed full snapshot age")
	}
	checkpoint.LastFullAt = time.Now().UTC().Add(-2 * ldapcache.DefaultPolicy().TTL)
	if checkpointErr := store.SetCBOR(key, checkpoint); checkpointErr != nil {
		t.Fatal(checkpointErr)
	}
	highest, fullExpected = 3, true
	if err := domain.refreshWithSearcher(context.Background(), host, search, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetCBOR(key, &checkpoint); err != nil {
		t.Fatal(err)
	}
	if checkpoint.USN != 3 || !checkpoint.LastFullAt.After(initialFull) {
		t.Fatal("aged full snapshot was not renewed")
	}
}

func TestRefreshPreservesGroupTypeForInventory(t *testing.T) {
	d := identityDomain(t)
	const groupType = "groupType"
	const groupName = "devs"
	const distribution = "2"
	entry := posixEntry(groupName, "group", "", "2001", "S-1-5-21-5-7-6-2001")
	var rootReads, pages int
	search := func(_ context.Context, req *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if req.BaseDN == "" {
			rootReads++
			root := ldap.NewEntry("", map[string][]string{
				"highestCommittedUSN": {"1"}, "defaultNamingContext": {d.baseDN}, "invocationId": {"inv"},
			})
			return &ldap.SearchResult{Entries: []*ldap.Entry{root}, Referrals: nil, Controls: nil}, nil
		}
		pages++
		group := &ldap.Entry{DN: entry.DN, Attributes: slices.Clone(entry.Attributes)}
		if slices.Contains(req.Attributes, groupType) {
			group.Attributes = append(group.Attributes, ldap.NewEntryAttribute(groupType, []string{distribution}))
		}
		return &ldap.SearchResult{
			Entries: []*ldap.Entry{group}, Referrals: nil, Controls: []ldap.Control{ldap.NewControlPaging(500)},
		}, nil
	}
	if err := d.refreshWithSearcher(t.Context(), "dc.example.test", search, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if rootReads != 2 || pages != 1 {
		t.Errorf("refresh made %d rootDSE reads and %d page searches, want 2 and 1", rootReads, pages)
	}
	rec, found, err := d.LDAPCacheState().LoadObjectRecordByDN(entry.DN)
	if err != nil || !found {
		t.Fatalf("cached group found = %t, error = %v", found, err)
	}
	if isEligibleListGroupRecord(nil, rec) || !slices.Equal(rec.Attributes["grouptype"], []string{distribution}) {
		t.Errorf("refreshed distribution group = %v; want persisted type and inventory exclusion", rec.Attributes)
	}
}

func TestRefreshCanceledBeforeSearch(t *testing.T) {
	d := identityDomain(t)
	cause := errors.New("caller deadline before refresh")
	ctx, cancel := context.WithDeadlineCause(t.Context(), time.Time{}, cause)
	defer cancel()
	search := func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
		t.Error("canceled refresh started an LDAP search")
		return nil, ctx.Err()
	}
	err := d.refreshWithSearcher(ctx, "dc.example.test", search, func() bool { return true })
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, cause) {
		t.Fatalf("refresh = %v; want deadline status and caller cause", err)
	}
}

func TestRefreshFailureBoundariesAndTombstones(t *testing.T) {
	const (
		cancelOnReply         = "cancel"
		cancelOnCommit        = "cancel before page commit"
		writeFailure          = "write-failure"
		tombstone             = "tombstone"
		corruptTombstoneIndex = "corrupt-tombstone-index"
	)
	for _, scenario := range []string{
		cancelOnReply, cancelOnCommit, "obsolete", "invocation-reset",
		writeFailure, "rename", tombstone, corruptTombstoneIndex,
	} {
		t.Run(scenario, func(t *testing.T) {
			directory := t.TempDir()
			stores := new(persist.Owner)
			store, initErr := stores.Open(directory)
			if initErr != nil {
				t.Fatal(initErr)
			}
			t.Cleanup(func() {
				if err := stores.Close(); err != nil {
					t.Error(err)
				}
			})
			domain, err := New(nil, Config{CacheWriter: ldapcache.Writer{State: ldapcache.NewState(nil, stores)}, DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
			if err != nil {
				t.Fatal(err)
			}
			host := "dc.example.test"
			key := checkpointPrefix + domain.dnsDomain + ":" + host + ":" + strings.ToLower(domain.baseDN)
			checkpoint := refreshCheckpoint{2, host, domain.baseDN, hex.EncodeToString([]byte("inv-a")), 1, time.Now()}
			if checkpointErr := store.SetCBOR(key, checkpoint); checkpointErr != nil {
				t.Fatal(checkpointErr)
			}
			oldDN := "CN=old," + domain.baseDN
			if saveErr := (ldapcache.Writer{State: ldapcache.NewState(nil, stores)}).SaveProjectedEntry(host, ldap.NewEntry(oldDN, map[string][]string{"objectClass": {"user"}, "objectGUID": {"guid"}, "sAMAccountName": {"old"}}), refreshProjection()); saveErr != nil {
				t.Fatal(saveErr)
			}
			if scenario == corruptTombstoneIndex {
				if corruptErr := store.SetCBOR("ldap:idx:v2:example.test:objectguid:"+hex.EncodeToString([]byte("guid")), 42); corruptErr != nil {
					t.Fatal(corruptErr)
				}
			}
			cause := errors.New("caller stopped refresh")
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			active, roots := true, 0
			search := func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
				if request.BaseDN == "" {
					roots++
					invocation := "inv-a"
					if scenario == "invocation-reset" && roots > 1 {
						invocation = "inv-b"
					}
					return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{"highestCommittedUSN": {"2"}, "defaultNamingContext": {domain.baseDN}, "invocationId": {invocation}})}}, nil
				}
				if scenario == cancelOnReply {
					cancel(cause)
				}
				if scenario == "obsolete" {
					active = false
				}
				if scenario == writeFailure {
					if closeErr := store.Close(); closeErr != nil {
						t.Fatal(closeErr)
					}
				}
				attributes := map[string][]string{"objectClass": {"user"}, "objectGUID": {"guid"}, "sAMAccountName": {"new"}, "uSNChanged": {"2"}}
				if scenario == tombstone || scenario == corruptTombstoneIndex {
					attributes["isDeleted"] = []string{"TRUE"}
				}
				return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=new,"+domain.baseDN, attributes)}, Controls: []ldap.Control{ldap.NewControlPaging(500)}}, nil
			}
			current := func() bool { return active }
			if scenario == cancelOnCommit {
				current = cancelAtPageCommit(func() { cancel(cause) })
			}
			err = domain.refreshWithSearcher(ctx, host, search, current)
			if scenario == cancelOnReply || scenario == cancelOnCommit {
				assertCanceledRefreshPage(t, domain.LDAPCacheState(), oldDN, "CN=new,"+domain.baseDN, err, cause)
			}
			if scenario == corruptTombstoneIndex && !errors.Is(err, persist.ErrCorrupt) {
				t.Fatalf("corrupt tombstone index appeared to resolve: %v", err)
			}
			if scenario == writeFailure {
				if closeErr := stores.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
				var reopenErr error
				store, reopenErr = stores.Open(directory)
				if reopenErr != nil {
					t.Fatal(reopenErr)
				}
			}
			var actual refreshCheckpoint
			if _, readErr := store.GetCBOR(key, &actual); readErr != nil {
				t.Fatal(readErr)
			}
			switch scenario {
			case "rename", tombstone:
				if err != nil || actual.USN != 2 {
					t.Fatalf("successful refresh: checkpoint=%v err=%v", actual, err)
				}
				if _, found, readErr := domain.LDAPCacheState().LoadObjectRecordByDN(oldDN); readErr != nil || found {
					t.Fatalf("removed identity retained: found = %t, error = %v", found, readErr)
				}
				if dn := domain.LDAPCacheState().FindDN(domain.dnsDomain, "samaccountname", "old"); dn != "" {
					t.Fatal("old index retained")
				}
			default:
				if err == nil || actual.USN != 1 || domain.lastUSN[host] != 0 {
					t.Fatalf("failed refresh advanced: checkpoint=%v err=%v", actual, err)
				}
			}
		})
	}
}

func cancelAtPageCommit(cancel func()) func() bool {
	checks := 0
	return func() bool {
		checks++
		// The first three checks follow identity, precede the page search,
		// and follow the page reply. The fourth admits the page commit.
		if checks == 4 {
			cancel()
		}
		return true
	}
}

func assertCanceledRefreshPage(t *testing.T, state *ldapcache.State, oldDN, newDN string, err, cause error) {
	t.Helper()
	if !errors.Is(err, context.Canceled) || !errors.Is(err, cause) {
		t.Errorf("refresh = %v; want cancellation status and caller cause", err)
	}
	if _, found, readErr := state.LoadObjectRecordByDN(oldDN); !found || readErr != nil {
		t.Errorf("canceled refresh lost original record: found=%t err=%v", found, readErr)
	}
	if _, found, readErr := state.LoadObjectRecordByDN(newDN); found || readErr != nil {
		t.Errorf("canceled refresh published new record: found=%t err=%v", found, readErr)
	}
}

func TestReadRefreshIdentityChecksBaseReplies(t *testing.T) {
	t.Parallel()
	const base = "DC=example,DC=test"
	const service = "CN=NTDS Settings,CN=dc," + base
	const invocation = "invocationId"
	root := func(dn, attribute, value string) *ldap.Entry {
		return ldap.NewEntry(dn, map[string][]string{
			"highestCommittedUSN": {"10"}, "defaultNamingContext": {base}, attribute: {value},
		})
	}
	reply := func(entry *ldap.Entry, referrals ...string) *ldap.SearchResult {
		return &ldap.SearchResult{Entries: []*ldap.Entry{entry}, Referrals: referrals, Controls: nil}
	}
	serviceRoot := reply(root("", "dsServiceName", service))
	directRoot := reply(root("", invocation, "inv"))
	serviceEntry := func(dn string) *ldap.Entry { return ldap.NewEntry(dn, map[string][]string{invocation: {"inv"}}) }
	const referral = "ldap://other.invalid"
	for _, tt := range []struct {
		name        string
		replies     []*ldap.SearchResult
		wantSuccess bool
	}{
		{name: "root DN mismatch", replies: []*ldap.SearchResult{reply(root(base, invocation, "inv"))}, wantSuccess: false},
		{name: "nil root entry", replies: []*ldap.SearchResult{reply(nil)}, wantSuccess: false},
		{
			name: "referred root reply", replies: []*ldap.SearchResult{reply(directRoot.Entries[0], referral)},
			wantSuccess: false,
		},
		{
			name: "service DN mismatch", replies: []*ldap.SearchResult{serviceRoot, reply(serviceEntry(base))},
			wantSuccess: false,
		},
		{name: "nil service entry", replies: []*ldap.SearchResult{serviceRoot, reply(nil)}, wantSuccess: false},
		{
			name: "referred service reply", replies: []*ldap.SearchResult{serviceRoot, reply(serviceEntry(service), referral)},
			wantSuccess: false,
		},
		{name: "direct invocation", replies: []*ldap.SearchResult{directRoot}, wantSuccess: true},
		{
			name:        "equivalent service DN",
			replies:     []*ldap.SearchResult{serviceRoot, reply(serviceEntry(strings.ToLower(service)))},
			wantSuccess: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			search, count := identityTestSearcher(t, tt.replies, service)
			id, usn, err := readRefreshIdentity(t.Context(), search, base)
			checkRefreshIdentity(t, id, usn, err, tt.wantSuccess)
			if searches := count(); searches != len(tt.replies) {
				t.Errorf("searches = %d, want %d", searches, len(tt.replies))
			}
		})
	}
}

func TestReadRefreshIdentityRejectsAmbiguousScalars(t *testing.T) {
	t.Parallel()
	const base = "DC=example,DC=test"
	const service = "CN=NTDS Settings,CN=dc," + base
	const usn = "highestCommittedUSN"
	const naming = "defaultNamingContext"
	const invocation = "invocationId"
	const serviceName = "dsServiceName"
	for _, tt := range []struct {
		name     string
		field    string
		fallback bool
	}{
		{name: "USN", field: usn, fallback: false},
		{name: "naming context", field: naming, fallback: false},
		{name: "direct invocation", field: invocation, fallback: false},
		{name: "service name", field: serviceName, fallback: false},
		{name: "fallback invocation", field: invocation, fallback: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			attrs := map[string][]string{usn: {"10"}, naming: {base}, invocation: {"inv"}}
			if tt.fallback || tt.field == serviceName {
				delete(attrs, invocation)
				attrs[serviceName] = []string{service}
			}
			root := ldap.NewEntry("", attrs)
			replies := []*ldap.SearchResult{{Entries: []*ldap.Entry{root}, Referrals: nil, Controls: nil}}
			target := root
			if tt.fallback {
				target = ldap.NewEntry(service, map[string][]string{invocation: {"inv"}})
				replies = append(replies, &ldap.SearchResult{Entries: []*ldap.Entry{target}, Referrals: nil, Controls: nil})
			}
			conflict := ldap.NewEntryAttribute(strings.ToUpper(tt.field), []string{"conflict"})
			target.Attributes = append(target.Attributes, conflict)
			search, count := identityTestSearcher(t, replies, service)
			id, value, err := readRefreshIdentity(t.Context(), search, base)
			checkRefreshIdentity(t, id, value, err, false)
			if !errors.Is(err, ldapattr.ErrAmbiguousMapping) || count() != len(replies) {
				t.Errorf("error = %v, searches = %d; want ambiguous %s after %d searches", err, count(), tt.field, len(replies))
			}
		})
	}
}

func TestReadRefreshIdentityInvocationBytes(t *testing.T) {
	t.Parallel()
	const base = "DC=example,DC=test"
	for _, tt := range []struct {
		name    string
		option  string
		wantID  string
		wantUSN uint64
		wantErr error
	}{
		{name: "binary scalar", option: "", wantID: "00ff80", wantUSN: 10, wantErr: nil},
		{name: "ranged invocation", option: ";binary;RANGE=0-*", wantID: "", wantUSN: 0, wantErr: ldapattr.ErrInvalidMapping},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := ldap.NewEntry("", map[string][]string{refreshHighestUSN: {"10"}, "defaultNamingContext": {base}})
			root.Attributes = append(root.Attributes, &ldap.EntryAttribute{
				Name: refreshInvocationID + tt.option, Values: nil, ByteValues: [][]byte{{0, 0xff, 0x80}},
			})
			replies := []*ldap.SearchResult{{Entries: []*ldap.Entry{root}, Referrals: nil, Controls: nil}}
			search, count := identityTestSearcher(t, replies, "")
			id, usn, err := readRefreshIdentity(t.Context(), search, base)
			if id != tt.wantID || usn != tt.wantUSN || !errors.Is(err, tt.wantErr) || count() != 1 {
				t.Errorf("identity = %q, %d, %v in %d searches; want %q, %d, %v in one", id, usn, err, count(),
					tt.wantID, tt.wantUSN, tt.wantErr)
			}
		})
	}
}

func identityTestSearcher(t *testing.T, replies []*ldap.SearchResult, service string) (refreshSearch, func() int) {
	t.Helper()
	searches := 0
	return func(_ context.Context, req *ldap.SearchRequest) (*ldap.SearchResult, error) {
		t.Helper()
		if searches >= len(replies) {
			t.Fatal("unexpected extra identity search")
		}
		wantBase := []string{"", service}[searches]
		if req.BaseDN != wantBase {
			t.Fatalf("search base = %q, want %q", req.BaseDN, wantBase)
		}
		result := replies[searches]
		searches++
		return result, nil
	}, func() int { return searches }
}

func checkRefreshIdentity(t *testing.T, id string, usn uint64, err error, wantSuccess bool) {
	t.Helper()
	if wantSuccess {
		if err != nil || id != "696e76" || usn != 10 {
			t.Errorf("identity = %q, %d, %v; want invocation and USN 10", id, usn, err)
		}
		return
	}
	if err == nil || id != "" || usn != 0 {
		t.Errorf("identity = %q, %d, %v; want error and no identity", id, usn, err)
	}
}

func TestRefreshValidatesAllEntryDNsBeforeApplyingTombstones(t *testing.T) {
	for _, tt := range []struct {
		name string
		dn   string
	}{
		{name: "same domain labels outside base", dn: "DC=example,OU=outside,DC=test"},
		{name: "foreign domain", dn: "CN=outside,DC=elsewhere,DC=test"},
		{name: "malformed DN", dn: "not a DN"},
		{name: "missing entry", dn: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			old := posixEntry("retained", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
			d := identityDomain(t, old)
			tombstone := ldap.NewEntry(old.DN, map[string][]string{"isDeleted": {"TRUE"}})
			var invalid *ldap.Entry
			if tt.dn != "" {
				invalid = ldap.NewEntry(tt.dn, nil)
			}
			checkRefreshRejectsPageEntries(t, d, []*ldap.Entry{tombstone, invalid})
			checkRefreshPageRecord(t, d, old.DN, true)
		})
	}
}

func checkRefreshRejectsPageEntries(t *testing.T, d *Domain, entries []*ldap.Entry) {
	t.Helper()
	root := ldap.NewEntry("", map[string][]string{
		refreshHighestUSN: {"10"}, "defaultNamingContext": {d.baseDN}, refreshInvocationID: {"inv"},
	})
	var roots, pages int
	search := func(_ context.Context, req *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if req.BaseDN == "" {
			roots++
			return &ldap.SearchResult{Entries: []*ldap.Entry{root}, Referrals: nil, Controls: nil}, nil
		}
		pages++
		return &ldap.SearchResult{Entries: entries, Referrals: nil, Controls: []ldap.Control{ldap.NewControlPaging(500)}}, nil
	}
	checkInvalidRefreshPage(t, d, search, "refresh page entry")
	if roots != 1 || pages != 1 {
		t.Errorf("refresh made %d rootDSE reads and %d page searches; want one of each", roots, pages)
	}
}

func TestRefreshRejectsInvalidPageBeforePersistence(t *testing.T) {
	continuation := ldap.NewControlPaging(500)
	continuation.SetCookie([]byte("next"))
	for _, tt := range []struct {
		name        string
		controls    []ldap.Control
		referrals   []string
		wantPages   int
		wantMessage string
	}{
		{name: "missing control", controls: nil, referrals: nil, wantPages: 1, wantMessage: "paging control missing"},
		{
			name: "invalid control type", controls: []ldap.Control{ldap.NewControlString(ldap.ControlTypePaging, false, "")},
			referrals: nil, wantPages: 1, wantMessage: "paging control invalid",
		},
		{
			name: "duplicate controls", controls: []ldap.Control{ldap.NewControlPaging(500), continuation},
			referrals: nil, wantPages: 1, wantMessage: "paging control duplicated",
		},
		{
			name: "referred", controls: []ldap.Control{ldap.NewControlPaging(500)},
			referrals: []string{"ldap://other.invalid"}, wantPages: 1, wantMessage: "continuation references",
		},
		{
			name: "repeated cookie", controls: []ldap.Control{continuation}, referrals: nil,
			wantPages: 2, wantMessage: "paging cookie repeated",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := identityDomain(t)
			good := posixEntry("good", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
			bad := posixEntry("bad", "user", "1002", "2001", "S-1-5-21-5-7-6-1002")
			root := ldap.NewEntry("", map[string][]string{
				"highestCommittedUSN": {"10"}, "defaultNamingContext": {d.baseDN}, "invocationId": {"inv"},
			})
			rootReads, pages := 0, 0
			search := func(_ context.Context, req *ldap.SearchRequest) (*ldap.SearchResult, error) {
				if req.BaseDN == "" {
					rootReads++
					return &ldap.SearchResult{Entries: []*ldap.Entry{root}, Referrals: nil, Controls: nil}, nil
				}
				pages++
				if tt.wantPages == 2 && pages == 1 {
					return &ldap.SearchResult{
						Entries: []*ldap.Entry{good}, Referrals: nil, Controls: []ldap.Control{continuation},
					}, nil
				}
				return &ldap.SearchResult{
					Entries: []*ldap.Entry{bad}, Referrals: tt.referrals, Controls: tt.controls,
				}, nil
			}
			checkInvalidRefreshPage(t, d, search, tt.wantMessage)
			if rootReads != 1 || pages != tt.wantPages {
				t.Errorf("refresh made %d rootDSE reads and %d page searches; want 1 and %d", rootReads, pages, tt.wantPages)
			}
			checkRefreshPageRecord(t, d, bad.DN, false)
			checkRefreshPageRecord(t, d, good.DN, tt.wantPages == 2)
		})
	}
}

func checkInvalidRefreshPage(t *testing.T, d *Domain, search refreshSearch, wantMessage string) {
	t.Helper()
	const host = "dc.example.test"
	err := d.refreshWithSearcher(t.Context(), host, search, func() bool { return true })
	if err == nil || !strings.Contains(err.Error(), wantMessage) {
		t.Errorf("refresh error = %v, want %q", err, wantMessage)
	}
	key := checkpointPrefix + d.dnsDomain + ":" + host + ":" + strings.ToLower(d.baseDN)
	var checkpoint refreshCheckpoint
	if found, err := d.identityStore().GetCBOR(key, &checkpoint); err != nil || found {
		t.Errorf("checkpoint found = %t, error = %v; want no checkpoint", found, err)
	}
}

func checkRefreshPageRecord(t *testing.T, d *Domain, dn string, want bool) {
	t.Helper()
	if _, found, err := d.LDAPCacheState().LoadObjectRecordByDN(dn); err != nil || found != want {
		t.Errorf("record %q found = %t, error = %v; want found = %t", dn, found, err, want)
	}
}

func TestRefreshPageCannotWriteIntoReplacementStore(t *testing.T) {
	t.Parallel()
	d := identityDomain(t)
	stores := d.LDAPCacheState().Persistence()
	page := refreshScan{host: "dc.example.test", store: stores.Active(), seen: make(map[string]bool)}
	if err := stores.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := stores.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	entry := posixEntry("retired", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	if err := d.applyRefreshPage(page, []*ldap.Entry{entry}); !errors.Is(err, bolterrors.ErrDatabaseNotOpen) {
		t.Fatalf("retired refresh returned %v, want closed store", err)
	}
	checkRefreshPageRecord(t, d, entry.DN, false)
	if err := d.cfg.CacheWriter.SaveProjectedEntry(page.host, entry, refreshProjection()); err != nil {
		t.Fatal(err)
	}
	checkRefreshPageRecord(t, d, entry.DN, true)
}

func TestRefreshPagingFailureResetAndIndependentDCs(t *testing.T) {
	stores := new(persist.Owner)
	store, initErr := stores.Open(t.TempDir())
	if initErr != nil {
		t.Fatal(initErr)
	}
	t.Cleanup(func() {
		if err := stores.Close(); err != nil {
			t.Error(err)
		}
	})
	domain, err := New(nil, Config{CacheWriter: ldapcache.Writer{State: ldapcache.NewState(nil, stores)}, DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	host := "dc1.example.test"
	key := checkpointPrefix + domain.dnsDomain + ":" + host + ":" + strings.ToLower(domain.baseDN)
	initial := refreshCheckpoint{2, host, domain.baseDN, hex.EncodeToString([]byte("inv-a")), 50, time.Now()}
	if err := store.SetCBOR(key, initial); err != nil {
		t.Fatal(err)
	}
	domain.lastUSN[host] = 50
	failure := errors.New("page two unavailable")
	failSecond := true
	pages := 0
	search := func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if request.BaseDN == "" {
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{"highestCommittedUSN": {"1200"}, "defaultNamingContext": {domain.baseDN}, "invocationId": {"inv-a"}})}}, nil
		}
		pages++
		if !strings.Contains(request.Filter, "uSNChanged>=51") || !strings.Contains(request.Filter, "uSNChanged<=1200") {
			t.Fatalf("unsafe USN range: %s", request.Filter)
		}
		if len(request.Attributes) < 10 || containsFold(request.Attributes, "*") {
			t.Fatal("unbounded projection")
		}
		if pages == 2 && failSecond {
			return nil, failure
		}
		first, end := (pages-1)*500, pages*500
		if end > 1101 {
			end = 1101
		}
		var entries []*ldap.Entry
		for index := first; index < end; index++ {
			entries = append(entries, ldap.NewEntry(fmt.Sprintf("CN=user%04d,%s", index, domain.baseDN), map[string][]string{"objectClass": {"user"}, "objectCategory": {"person"}, "objectGUID": {fmt.Sprint(index)}, "sAMAccountName": {fmt.Sprintf("user%04d", index)}, "uidNumber": {fmt.Sprint(10000 + index)}, "uSNChanged": {fmt.Sprint(index + 51)}}))
		}
		control := ldap.NewControlPaging(500)
		if end < 1101 {
			control.SetCookie([]byte(fmt.Sprint(pages)))
		}
		return &ldap.SearchResult{Entries: entries, Controls: []ldap.Control{control}}, nil
	}
	if err := domain.refreshWithSearcher(context.Background(), host, search, func() bool { return true }); !errors.Is(err, failure) {
		t.Fatalf("error=%v", err)
	}
	var checkpoint refreshCheckpoint
	if _, err := store.GetCBOR(key, &checkpoint); err != nil || checkpoint.USN != 50 || domain.lastUSN[host] != 50 {
		t.Fatal("failed page advanced checkpoint")
	}
	failSecond, pages = false, 0
	if err := domain.refreshWithSearcher(context.Background(), host, search, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if pages != 3 || domain.lastUSN[host] != 1200 {
		t.Fatal("multi-page refresh incomplete")
	}
	count, countErr := store.CountPrefix("ldap:obj:v2:example.test:")
	if countErr != nil || count != 1101 {
		t.Fatalf("changes=%d, error=%v", count, countErr)
	}
	resetSearch := func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if request.BaseDN == "" {
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{"highestCommittedUSN": {"5"}, "defaultNamingContext": {domain.baseDN}, "invocationId": {"inv-b"}})}}, nil
		}
		if !strings.Contains(request.Filter, "uSNChanged>=0") {
			t.Fatal("reset/cross-DC USN reused")
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=survivor,"+domain.baseDN, map[string][]string{"objectClass": {"user"}, "sAMAccountName": {"survivor"}, "uSNChanged": {"5"}})}, Controls: []ldap.Control{ldap.NewControlPaging(500)}}, nil
	}
	if err := domain.refreshWithSearcher(context.Background(), "dc2.example.test", resetSearch, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if domain.lastUSN[host] != 1200 || domain.lastUSN["dc2.example.test"] != 5 {
		t.Fatal("DC checkpoints mixed")
	}
	if count, err := store.CountPrefix("ldap:obj:v2:example.test:"); err != nil || count != 1 {
		t.Fatal("batched full refresh retained removed identities", count, err)
	}
	if dn := domain.LDAPCacheState().FindDN("example.test", "samaccountname", "user1100"); dn != "" {
		t.Fatal("batched full refresh retained removed index", dn)
	}
	if err := domain.refreshWithSearcher(context.Background(), host, resetSearch, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if domain.lastUSN[host] != 5 {
		t.Fatal("invocation reset not adopted")
	}
	if _, found, _ := domain.LDAPCacheState().LoadObjectRecordByDN("CN=user0000," + domain.baseDN); found {
		t.Fatal("reset retained removed identity")
	}
	if err := domain.refreshWithSearcher(context.Background(), "stale.example.test", resetSearch, func() bool { return false }); err == nil {
		t.Fatal("obsolete refresh accepted")
	}
}
