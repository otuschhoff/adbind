package domain

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/persist"
	goLDAP "github.com/otuschhoff/ldap/v3"
)

func TestSearchMatchingDNWithoutLDAPSession(t *testing.T) {
	t.Parallel()
	var domain Domain
	entry, err := domain.searchMatchingDN(t.Context(), &ldapclient.ADClient{}, &goLDAP.SearchRequest{}, "distinguishedName")
	if entry != nil || !goLDAP.IsErrorWithCode(err, goLDAP.ErrorNetwork) {
		t.Fatalf("entry = %v, error = %v; want network failure and no entry", entry, err)
	}
}

func TestPOSIXIDByDNCancellation(t *testing.T) {
	user := posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	group := posixEntry("devs", "group", "", "2001", "S-1-5-21-5-7-6-2001")
	d := identityDomain(t, user, group)
	for _, read := range []struct {
		name string
		dn   string
		id   uint32
		run  func(*Domain, string) (uint32, error)
	}{
		{name: "user uid", dn: user.DN, id: 1001, run: (*Domain).GetUIDByDN},
		{name: "primary gid", dn: user.DN, id: 2001, run: (*Domain).GetGIDByDN},
		{name: "group gid", dn: group.DN, id: 2001, run: (*Domain).GetGIDByDN},
	} {
		t.Run(read.name, func(t *testing.T) {
			if id, err := read.run(d, read.dn); id != read.id || err != nil {
				t.Fatalf("cached mapping = %d, %v; want %d", id, err, read.id)
			}
			cause := errors.New("caller stopped dn mapping")
			ctx, cancel := context.WithDeadlineCause(t.Context(), time.Time{}, cause)
			defer cancel()
			id, err := read.run(d.WithContext(ctx), read.dn)
			assertCanceledDNMapping(t, id, err, context.DeadlineExceeded, cause)
			checkDNMappingPublication(t, d, read.dn, read.run)
		})
	}
}

func TestPOSIXIDByDNCanceledCacheMiss(t *testing.T) {
	d := identityDomain(t)
	const dn = "CN=missing,DC=example,DC=test"
	if id, err := d.GetUIDByDN(dn); id != 0 || !errors.Is(err, ldapattr.ErrIdentityNotFound) {
		t.Fatalf("uncanceled miss = %d, %v; want identity not found", id, err)
	}
	cause := errors.New("caller stopped during dn record read")
	parent, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	ctx := &cancellingIdentityContext{
		Context: parent,
		checks:  atomic.Int64{},
		cancel:  func() { cancel(cause) },
	}
	// Cancel after DN admission and store admission, at the store return check.
	ctx.checks.Store(3)
	id, err := d.WithContext(ctx).GetUIDByDN(dn)
	assertCanceledDNMapping(t, id, err, context.Canceled, cause)
}

func TestPOSIXIDByDNValidatesBaseReplyBeforeCaching(t *testing.T) {
	const dn = "cn=alice,dc=example,dc=test"
	const otherDN = "cn=bob,dc=example,dc=test"
	const class = "user"
	matching := goLDAP.NewEntry(dn, map[string][]string{dnClassAttribute: {class}, dnVerifyGIDAttribute: {"2001"}})
	other := goLDAP.NewEntry(otherDN, map[string][]string{dnClassAttribute: {class}, dnVerifyGIDAttribute: {"2002"}})
	for _, tt := range []struct {
		name    string
		entries []*goLDAP.Entry
		refer   bool
		wantErr error
		wantID  uint32
	}{
		{name: "wrong dn", entries: []*goLDAP.Entry{other}, refer: false, wantErr: ldapattr.ErrAmbiguousMapping, wantID: 0},
		{
			name: "non-singleton base reply", entries: []*goLDAP.Entry{matching, other},
			refer: false, wantErr: ldapattr.ErrAmbiguousMapping, wantID: 0,
		},
		{
			name: "referred base reply", entries: []*goLDAP.Entry{matching},
			refer: true, wantErr: ldapattr.ErrInvalidMapping, wantID: 0,
		},
		{name: "no base entry", entries: nil, refer: false, wantErr: ldapattr.ErrIdentityNotFound, wantID: 0},
		{name: "primary gid", entries: []*goLDAP.Entry{matching}, refer: false, wantErr: nil, wantID: 2001},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := identityDomain(t)
			searches := installDNVerificationTestClient(t, d, tt.entries, tt.refer)
			if id, err := d.GetGIDByDN(dn); id != tt.wantID || !errors.Is(err, tt.wantErr) {
				t.Errorf("gid = %d, %v; want %d, %v", id, err, tt.wantID, tt.wantErr)
			}
			if got := searches.Load(); got != 1 {
				t.Errorf("searches = %d; want 1", got)
			}
			checkDNVerificationCachedRecord(t, d, dn, tt.wantErr == nil)
			checkDNVerificationCachedRecord(t, d, otherDN, false)
		})
	}
}

func checkDNMappingPublication(t *testing.T, d *Domain, dn string, read func(*Domain, string) (uint32, error)) {
	t.Helper()
	cause := errors.New("caller stopped before dn mapping publication")
	parent, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	ctx := &cancellingIdentityContext{
		Context: parent,
		checks:  atomic.Int64{},
		cancel:  func() { cancel(cause) },
	}
	const initialChecks = 1 << 30
	ctx.checks.Store(initialChecks)
	view := d.WithContext(ctx)
	if id, err := read(view, dn); id == 0 || err != nil {
		t.Fatalf("cached mapping = %d, %v; want a POSIX ID", id, err)
	}
	ctx.checks.Store(initialChecks - ctx.checks.Load())
	id, err := read(view, dn)
	assertCanceledDNMapping(t, id, err, context.Canceled, cause)
}

func assertCanceledDNMapping(t *testing.T, id uint32, err, status, cause error) {
	t.Helper()
	if id != 0 || !errors.Is(err, status) || !errors.Is(err, cause) {
		t.Fatalf("dn mapping = %d, %v; want zero id and both %v and %v", id, err, status, cause)
	}
}

func TestGetSAMAccountNameByDNSelfHealsStaleIndex(t *testing.T) {
	storeDir := t.TempDir()
	stores := new(persist.Owner)
	defer closeFixtureStore(t, stores)
	if _, err := stores.Open(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("stores.Open() error = %v", err)
	}

	dn := "CN=alice,DC=testdomain,DC=local"
	userEntry := &goLDAP.Entry{DN: dn}
	userEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "person", "user"}},
		{Name: "sAMAccountName", Values: []string{"alice_new"}},
	}
	(ldapcache.Writer{State: ldapcache.NewState(nil, stores)}).SaveEntry("dc1.testdomain.local", userEntry)

	d, err := New(nil, Config{CacheWriter: ldapcache.Writer{State: ldapcache.NewState(nil, stores)}, DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	d.idx.setDNSAM(dn, "alice_old")

	got := d.GetSAMAccountNameByDN(dn)
	if got != "alice_new" {
		t.Fatalf("GetSAMAccountNameByDN initial = %q, want fresh %q", got, "alice_new")
	}

	d.verifyDNIndexMappings(t.Context(), dn)

	if got = d.GetSAMAccountNameByDN(dn); got != "alice_new" {
		t.Fatalf("GetSAMAccountNameByDN after verify = %q, want %q", got, "alice_new")
	}

	if healed := d.idx.GetSAMByDN(dn); healed != "alice_new" {
		t.Fatalf("GetSAMByDN after self-heal = %q, want %q", healed, "alice_new")
	}
}

func TestGetSAMAccountNameByDNCanceledCacheHit(t *testing.T) {
	for _, tt := range []struct {
		name        string
		durable     bool
		cancelCheck int64
	}{
		{"before durable index read", true, 2},
		{"durable index read", true, 3},
		{"verification admission", true, 4},
		{"fallback cache read", false, 3},
		{"hint admission", false, 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const username = "alice"
			user := posixEntry(username, "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
			d := identityDomain(t, user)
			if !tt.durable {
				d.idx.stores = nil
			}
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctx := &cancellingIdentityContext{Context: parent, checks: atomic.Int64{}, cancel: cancel}
			ctx.checks.Store(tt.cancelCheck)
			if got := d.WithContext(ctx).GetSAMAccountNameByDN(user.DN); got != "" || parent.Err() == nil {
				t.Errorf("expected empty name from canceled lookup; name=%q context=%v", got, parent.Err())
			}
			if len(d.dnSAMVerifyPending)+len(d.idx.dnSAM) != 0 {
				t.Fatal("canceled name lookup queued verification or published a hint")
			}
			if got := d.GetSAMAccountNameByDN(user.DN); got != username {
				t.Fatalf("uncanceled name lookup = %q; want %q", got, username)
			}
			key := strings.ToLower(user.DN)
			_, queued := d.dnSAMVerifyPending[key]
			wantHint := ""
			if !tt.durable {
				wantHint = username
			}
			if hint := d.idx.dnSAM[key]; queued != tt.durable || hint != wantHint {
				t.Fatalf("uncanceled lookup: durable=%t queued=%t hint=%q", tt.durable, queued, hint)
			}
		})
	}
}

func TestGetSAMAccountNameByDNValidatesLiveReply(t *testing.T) {
	const dn = "cn=alice,dc=example,dc=test"
	const equivalentDN = "CN=\\41lice,DC=example,DC=test"
	const wrongDN = "cn=bob,dc=example,dc=test"
	const sam = "alice"
	matching := goLDAP.NewEntry(equivalentDN, map[string][]string{"sAMAccountName": {" Alice "}})
	wrong := goLDAP.NewEntry(wrongDN, map[string][]string{"sAMAccountName": {"Bob"}})
	for _, tt := range []struct {
		name    string
		entries []*goLDAP.Entry
		refer   bool
		want    string
	}{
		{name: "wrong DN", entries: []*goLDAP.Entry{wrong}, refer: false, want: ""},
		{name: "multiple entries", entries: []*goLDAP.Entry{matching, wrong}, refer: false, want: ""},
		{name: "entry with referral", entries: []*goLDAP.Entry{matching}, refer: true, want: ""},
		{name: "empty result", entries: nil, refer: false, want: ""},
		{name: "equivalent DN", entries: []*goLDAP.Entry{matching}, refer: false, want: sam},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := identityDomain(t)
			d.idx.stores = nil // Observe hint updates independently of object-cache writes.
			searches := installDNVerificationTestClient(t, d, tt.entries, tt.refer)
			if got := d.GetSAMAccountNameByDN(dn); got != tt.want {
				t.Errorf("name = %q; want %q", got, tt.want)
			}
			if hint := d.idx.GetSAMByDN(dn); hint != tt.want {
				t.Errorf("hint = %q; want %q", hint, tt.want)
			}
			if got := searches.Load(); got != 1 {
				t.Errorf("searches = %d; want 1", got)
			}
			checkDNVerificationCachedRecord(t, d, wrongDN, false)
			checkDNVerificationCachedRecord(t, d, equivalentDN, tt.want != "")
		})
	}
}

func TestDNIndexVerificationCapsPendingWork(t *testing.T) {
	const capacity = 1024
	const overflowDN = "cn=overflow,dc=example,dc=test"
	const account = "overflow"
	d := identityDomain(t)
	d.idx.stores = nil
	for i := range capacity {
		d.scheduleDNIndexVerification(t.Context(), fmt.Sprintf("cn=pending-%d,dc=example,dc=test", i))
	}
	if got := len(d.dnSAMVerifyPending); got != capacity {
		t.Fatalf("pending before overflow = %d; want %d", got, capacity)
	}

	d.idx.setDNSAM(overflowDN, account)
	if got := d.GetSAMAccountNameByDN(overflowDN); got != account {
		t.Fatalf("lookup at capacity = %q; want %q", got, account)
	}
	if _, queued := d.dnSAMVerifyPending[overflowDN]; queued {
		t.Error("queue admitted a new DN at capacity")
	}
	if got := len(d.dnSAMVerifyPending); got != capacity {
		t.Errorf("pending after overflow = %d; want %d", got, capacity)
	}

	d.runDNIndexVerificationBatch(1)
	d.GetSAMAccountNameByDN(overflowDN)
	if _, queued := d.dnSAMVerifyPending[overflowDN]; !queued {
		t.Error("skipped DN was not admitted after a slot became available")
	}
}

func TestDNIndexVerificationPreservesAdmissionOrder(t *testing.T) {
	const batchSize = 256
	const nextDN = "cn=next,dc=example,dc=test"
	d := identityDomain(t)
	d.idx.stores = nil
	dns := make([]string, batchSize+1)
	for i := range dns {
		dns[i] = fmt.Sprintf("cn=verify-%d,dc=example,dc=test", i)
		d.scheduleDNIndexVerification(t.Context(), dns[i])
	}
	// A repeated hit must not move the oldest DN to the back.
	d.scheduleDNIndexVerification(t.Context(), " "+strings.ToUpper(dns[0])+" ")

	d.runDNIndexVerificationBatch(batchSize)
	for _, dn := range dns[:batchSize] {
		if _, ok := d.dnSAMVerifyLast[dn]; !ok {
			t.Fatalf("first batch did not take older DN %q", dn)
		}
	}
	oldest := dns[batchSize]
	if _, ok := d.dnSAMVerifyPending[oldest]; !ok {
		t.Fatal("first batch did not leave the newest DN pending")
	}

	d.scheduleDNIndexVerification(t.Context(), nextDN)
	d.runDNIndexVerificationBatch(1)
	if _, ok := d.dnSAMVerifyLast[oldest]; !ok {
		t.Fatal("a new arrival overtook an already pending DN")
	}
	if _, ok := d.dnSAMVerifyPending[nextDN]; !ok {
		t.Fatal("new arrival did not remain pending")
	}

	d.runDNIndexVerificationBatch(batchSize)
	if _, ok := d.dnSAMVerifyLast[nextDN]; !ok {
		t.Error("final batch did not take the new arrival")
	}
	if got := len(d.dnSAMVerifyPending); got != 0 {
		t.Errorf("pending after final batch = %d; want 0", got)
	}
}

func TestDNIndexVerificationStartsOneWorker(t *testing.T) {
	d := identityDomain(t)
	d.idx.stores = nil
	synctest.Test(t, func(t *testing.T) {
		t.Cleanup(func() {
			if err := d.Close(); err != nil {
				t.Error(err)
			}
		})
		for i := range dnIndexVerifyBatchSize + 1 {
			dn := fmt.Sprintf("cn=verify-%d,dc=example,dc=test", i)
			d.scheduleDNIndexVerification(t.Context(), dn)
		}

		var starters sync.WaitGroup
		starters.Go(d.startDNSAMVerificationLoop)
		starters.Go(d.WithContext(t.Context()).startDNSAMVerificationLoop)
		starters.Wait()
		synctest.Wait()
		time.Sleep(dnIndexVerifyInterval)
		synctest.Wait()
		d.dnSAMVerifyMu.Lock()
		dequeued, pending := len(d.dnSAMVerifyLast), len(d.dnSAMVerifyPending)
		d.dnSAMVerifyMu.Unlock()
		if dequeued != dnIndexVerifyBatchSize {
			t.Errorf("first tick dequeued %d DNs; want %d", dequeued, dnIndexVerifyBatchSize)
		}
		if pending != 1 {
			t.Errorf("first tick left %d pending DNs; want 1", pending)
		}

		time.Sleep(dnIndexVerifyInterval)
		synctest.Wait()
		d.dnSAMVerifyMu.Lock()
		pending = len(d.dnSAMVerifyPending)
		d.dnSAMVerifyMu.Unlock()
		if pending != 0 {
			t.Errorf("second tick left %d pending DNs; want 0", pending)
		}
	})
}

func TestDNIndexVerificationExpiresThrottleHistory(t *testing.T) {
	d := identityDomain(t)
	synctest.Test(t, func(t *testing.T) {
		const expiredDN = "cn=expired,dc=example,dc=test"
		const recentDN = "cn=recent,dc=example,dc=test"
		cutoff := time.Now().Add(-dnIndexVerifyMinInterval)
		d.dnSAMVerifyLast[expiredDN] = cutoff
		d.dnSAMVerifyLast[recentDN] = cutoff.Add(time.Nanosecond)

		// An idle batch must remove expired history without disturbing active throttles.
		d.runDNIndexVerificationBatch(dnIndexVerifyBatchSize)
		if _, ok := d.dnSAMVerifyLast[expiredDN]; ok {
			t.Error("idle batch retained history at the expiry boundary")
		}
		if got := d.dnSAMVerifyLast[recentDN]; !got.Equal(cutoff.Add(time.Nanosecond)) {
			t.Errorf("idle batch changed active throttle timestamp: %v", got)
		}

		d.scheduleDNIndexVerification(t.Context(), expiredDN)
		d.scheduleDNIndexVerification(t.Context(), recentDN)
		if _, ok := d.dnSAMVerifyPending[expiredDN]; !ok {
			t.Error("expired DN was not eligible for verification again")
		}
		if _, ok := d.dnSAMVerifyPending[recentDN]; ok {
			t.Error("recent DN was queued before its throttle expired")
		}
	})
}

func TestDNIndexVerificationStopsWithDomain(t *testing.T) {
	const username = "alice"
	const staleName = "old"
	const otherName = "other"
	user := posixEntry(username, "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	d := identityDomain(t, user)
	d.idx.stores = nil
	d.idx.setDNSAM(user.DN, staleName)
	if got := d.GetSAMAccountNameByDN(user.DN); got != staleName {
		t.Fatalf("cached name before shutdown = %q; want old", got)
	}
	key := strings.ToLower(user.DN)
	if _, ok := d.dnSAMVerifyPending[key]; !ok {
		t.Fatal("running domain did not queue verification")
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	if len(d.dnSAMVerifyPending)+len(d.dnSAMVerifyQueue)+len(d.dnSAMVerifyLast) != 0 {
		t.Error("shutdown retained verification queue or throttle state")
	}
	d.runDNIndexVerificationBatch(1)
	if got := d.idx.GetSAMByDN(user.DN); got != staleName {
		t.Errorf("stopped verification updated cached name to %q", got)
	}
	otherDN := "CN=other,DC=example,DC=test"
	d.idx.setDNSAM(otherDN, otherName)
	if got := d.GetSAMAccountNameByDN(otherDN); got != otherName {
		t.Errorf("cached name after shutdown = %q; want other", got)
	}
	if _, ok := d.dnSAMVerifyPending[strings.ToLower(otherDN)]; ok {
		t.Error("stopped domain admitted new verification")
	}
}

func TestDNIndexVerificationCancelsInFlightSearch(t *testing.T) {
	const host = "verify.test"
	const dn = "CN=stale,DC=example,DC=test"
	searchSeen := make(chan struct{}, 1)
	var searches atomic.Int32
	server := ldaptest.Start(nil, t, host, func(packet *ber.Packet) []byte {
		tag := packet.Children[1].Tag
		if tag == goLDAP.ApplicationBindRequest {
			return ldaptest.Result(packet, goLDAP.ApplicationBindResponse, goLDAP.LDAPResultSuccess)
		}
		if tag == goLDAP.ApplicationSearchRequest && searches.Add(1) == 1 {
			searchSeen <- struct{}{}
		}
		return nil
	})
	var cfg ldapclient.Config
	cfg.Server, cfg.Trust, cfg.Dialer = server.URL, server.Trust, server
	cfg.Isolated, cfg.AllowAnonymousRootBind = true, true
	client, err := ldapclient.NewADClientContext(t.Context(), nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	d := identityDomain(t)
	d.dcClients[host] = client
	d.idx.stores = nil
	d.idx.setDNSAM(dn, "stale")
	d.GetSAMAccountNameByDN(dn)

	request, cancel := context.WithCancel(t.Context())
	cancel()
	d.wg.Go(func() { d.WithContext(request).runDNIndexVerificationBatch(1) })
	waitForDNVerification(t, searchSeen, "verification never sent its LDAP search")
	closed := make(chan error, 1)
	go func() { closed <- d.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		client.Close()
		t.Fatalf("domain close did not cancel the unanswered verification search; result after cleanup: %v", <-closed)
	}
	if got := searches.Load(); got != 1 {
		t.Errorf("verification sent %d searches; want 1", got)
	}
}

func waitForDNVerification(t *testing.T, seen <-chan struct{}, failure string) {
	t.Helper()
	select {
	case <-seen:
	case <-time.After(3 * time.Second):
		t.Fatal(failure)
	}
}

func TestDNIndexVerificationValidatesLDAPResultBeforeCaching(t *testing.T) {
	const dn = "cn=alice,dc=example,dc=test"
	const equivalentDN = "CN=\\41lice,DC=example,DC=test"
	const wrongDN = "cn=bob,dc=example,dc=test"
	entry := func(dn string) *goLDAP.Entry {
		return goLDAP.NewEntry(dn, map[string][]string{
			"objectClass": {"user"}, "sAMAccountName": {"fresh"},
			dnVerifyUIDAttribute: {"1001"}, dnVerifyGIDAttribute: {"2001"},
		})
	}
	for _, tt := range []struct {
		name    string
		entries []*goLDAP.Entry
		refer   bool
		valid   bool
	}{
		{name: "wrong DN", entries: []*goLDAP.Entry{entry(wrongDN)}, refer: false, valid: false},
		{name: "multiple entries", entries: []*goLDAP.Entry{entry(dn), entry(wrongDN)}, refer: false, valid: false},
		{name: "empty result", entries: nil, refer: false, valid: false},
		{name: "entry with referral", entries: []*goLDAP.Entry{entry(dn)}, refer: true, valid: false},
		{name: "equivalent DN", entries: []*goLDAP.Entry{entry(equivalentDN)}, refer: false, valid: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := identityDomain(t)
			searches := installDNVerificationTestClient(t, d, tt.entries, tt.refer)
			d.idx.stores = nil
			d.idx.setDNSAM(dn, "stale")
			d.GetSAMAccountNameByDN(dn)
			d.runDNIndexVerificationBatch(1)
			if got := searches.Load(); got != 1 {
				t.Errorf("verification sent %d searches; want 1", got)
			}

			wantSAM, wantUID, wantGID := "stale", uint32(0), uint32(0)
			if tt.valid {
				wantSAM, wantUID, wantGID = "fresh", 1001, 2001
			}
			if sam, uid, gid := d.idx.GetSAMByDN(dn), d.idx.GetUIDByDN(dn), d.idx.GetGIDByDN(dn); sam != wantSAM ||
				uid != wantUID || gid != wantGID {
				t.Errorf("hints = (%q, %d, %d); want (%q, %d, %d)", sam, uid, gid, wantSAM, wantUID, wantGID)
			}
			for _, candidate := range []string{dn, wrongDN, equivalentDN} {
				checkDNVerificationCachedRecord(t, d, candidate, tt.valid && candidate == equivalentDN)
			}
		})
	}
}

func checkDNVerificationCachedRecord(t *testing.T, d *Domain, dn string, wantRecord bool) {
	t.Helper()
	_, found, err := d.LDAPCacheState().LoadObjectRecordByDNFromStoreContext(t.Context(), d.identityStore(), dn)
	if err != nil || found != wantRecord {
		t.Errorf("cached %q: found=%t err=%v; want found=%t", dn, found, err, wantRecord)
	}
}

func installDNVerificationTestClient(t *testing.T, d *Domain, entries []*goLDAP.Entry, refer bool) *atomic.Int32 {
	t.Helper()
	const host = "verify.test"
	var searches atomic.Int32
	server := ldaptest.Start(nil, t, host, func(packet *ber.Packet) []byte {
		tag := packet.Children[1].Tag
		if tag == goLDAP.ApplicationBindRequest {
			return ldaptest.Result(packet, goLDAP.ApplicationBindResponse, goLDAP.LDAPResultSuccess)
		}
		if tag != goLDAP.ApplicationSearchRequest {
			return nil
		}
		searches.Add(1)
		result := ldaptest.Search(packet, entries...)
		if !refer {
			return result
		}
		message := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		message.AppendChild(packet.Children[0])
		referral := ber.Encode(ber.ClassApplication, ber.TypeConstructed, goLDAP.ApplicationSearchResultReference, nil, "")
		referral.AppendChild(ber.NewString(
			ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "ldap://other.example.test", "",
		))
		message.AppendChild(referral)
		return append(message.Bytes(), result...)
	})
	var cfg ldapclient.Config
	cfg.Server, cfg.Trust, cfg.Dialer = server.URL, server.Trust, server
	cfg.Isolated, cfg.AllowAnonymousRootBind = true, true
	client, err := ldapclient.NewADClientContext(t.Context(), nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	d.dcClients[host] = client
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	return &searches
}

func TestGetSAMAccountNameByDNIgnoresStaleIndexOnMissingRecord(t *testing.T) {
	storeDir := t.TempDir()
	stores := new(persist.Owner)
	defer closeFixtureStore(t, stores)
	if _, err := stores.Open(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("stores.Open() error = %v", err)
	}

	dn := "CN=ghost,DC=testdomain,DC=local"
	d, err := New(nil, Config{CacheWriter: ldapcache.Writer{State: ldapcache.NewState(nil, stores)}, DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	d.idx.setDNSAM(dn, "ghost_old")

	got := d.GetSAMAccountNameByDN(dn)
	if got != "" {
		t.Fatalf("missing record trusted stale index: %q", got)
	}

	d.verifyDNIndexMappings(t.Context(), dn)
	if got = d.GetSAMAccountNameByDN(dn); got != "" {
		t.Fatalf("missing record trusted after verify: %q", got)
	}
}
