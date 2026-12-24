package smb

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/otuschhoff/adbind/ad/gpo"
	"github.com/otuschhoff/adbind/ad/kerberos"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

type stubQuerier struct {
	rootDSECalls int
	entries      []adldap.Entry
}

func (q *stubQuerier) Query(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
	if req.BaseDN == "" && req.Scope == adldap.ScopeBaseObject {
		q.rootDSECalls++
		return []adldap.Entry{{
			Attributes: []adldap.Attribute{
				{Name: schema.RootDSEDefaultNamingContext, Values: [][]byte{[]byte("DC=example,DC=com")}},
				{Name: schema.RootDSEDNSHostName, Values: [][]byte{[]byte("dc01.example.com")}},
			},
		}}, nil
	}
	if req.Scope == adldap.ScopeBaseObject {
		for _, entry := range q.entries {
			if strings.EqualFold(entry.DN, req.BaseDN) {
				return []adldap.Entry{entry}, nil
			}
		}
		return nil, nil
	}
	if strings.Contains(req.Filter, "displayName=") {
		var matched []adldap.Entry
		for _, entry := range q.entries {
			name := entry.Text(schema.AttrDisplayName)
			if strings.Contains(req.Filter, "displayName="+name+")") {
				matched = append(matched, entry)
			}
		}
		return matched, nil
	}
	return q.entries, nil
}

func sampleGPOEntries() []adldap.Entry {
	return []adldap.Entry{
		{
			DN: "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=example,DC=com",
			Attributes: []adldap.Attribute{
				{Name: schema.AttrCN, Values: [][]byte{[]byte("{31B2F340-016D-11D2-945F-00C04FB984F9}")}},
				{Name: schema.AttrDisplayName, Values: [][]byte{[]byte("Default Domain Policy")}},
				{Name: schema.AttrGPCFileSysPath, Values: [][]byte{[]byte(`\\example.com\sysvol\example.com\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}`)}},
				{Name: schema.AttrVersionNumber, Values: [][]byte{[]byte("65537")}},
				{Name: schema.AttrFlags, Values: [][]byte{[]byte("0")}},
			},
		},
		{
			DN: "CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=example,DC=com",
			Attributes: []adldap.Attribute{
				{Name: schema.AttrCN, Values: [][]byte{[]byte("{6AC1786C-016F-11D2-945F-00C04FB984F9}")}},
				{Name: schema.AttrDisplayName, Values: [][]byte{[]byte("Default Domain Controllers Policy")}},
				{Name: schema.AttrGPCFileSysPath, Values: [][]byte{[]byte(`\\example.com\sysvol\example.com\Policies\{6AC1786C-016F-11D2-945F-00C04FB984F9}`)}},
				{Name: schema.AttrVersionNumber, Values: [][]byte{[]byte("1")}},
				{Name: schema.AttrFlags, Values: [][]byte{[]byte("0")}},
			},
		},
	}
}

func sampleSYSVOLFS() fstest.MapFS {
	return fstest.MapFS{
		"example.com/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/GPT.INI": &fstest.MapFile{
			Data: []byte("[General]\r\nVersion=65537\r\ndisplayName=Default Domain Policy\r\n"),
		},
		"example.com/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf": &fstest.MapFile{
			Data: []byte("[System Access]\r\nMinimumPasswordLength = 14\r\n"),
		},
		"example.com/Policies/{6AC1786C-016F-11D2-945F-00C04FB984F9}/GPT.INI": &fstest.MapFile{
			Data: []byte("[General]\r\nVersion=1\r\ndisplayName=Default Domain Controllers Policy\r\n"),
		},
	}
}

func TestClientAutoDiscoveryAndOperations(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	querier := &stubQuerier{entries: sampleGPOEntries()}
	client := NewClientWithQuerier(querier, WithFileStore(gpo.FSStore(sampleSYSVOLFS())))

	domainBase, err := client.DomainBase(ctx)
	if err != nil {
		t.Fatalf("DomainBase() error: %v", err)
	}
	if domainBase != "DC=example,DC=com" {
		t.Fatalf("DomainBase() = %q, want DC=example,DC=com", domainBase)
	}
	domain, err := client.Domain(ctx)
	if err != nil {
		t.Fatalf("Domain() error: %v", err)
	}
	if domain != "example.com" {
		t.Fatalf("Domain() = %q, want example.com", domain)
	}
	if querier.rootDSECalls != 1 {
		t.Fatalf("rootDSECalls = %d, want 1 (cached)", querier.rootDSECalls)
	}

	list, err := client.List(ctx)
	if err != nil {
		t.Fatalf("List() error: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("len(List()) = %d, want 2", len(list))
	}
	if list[0].DisplayName != "Default Domain Controllers Policy" {
		t.Fatalf("list[0].DisplayName = %q, want Default Domain Controllers Policy", list[0].DisplayName)
	}

	byGUID, err := client.Get(ctx, "31b2f340-016d-11d2-945f-00c04fb984f9")
	if err != nil {
		t.Fatalf("Get(bare GUID) error: %v", err)
	}
	if byGUID.DisplayName != "Default Domain Policy" {
		t.Fatalf("byGUID.DisplayName = %q, want Default Domain Policy", byGUID.DisplayName)
	}

	byName, err := client.Get(ctx, "Default Domain Policy")
	if err != nil {
		t.Fatalf("Get(name) error: %v", err)
	}
	if byName.GUID != "{31B2F340-016D-11D2-945F-00C04FB984F9}" {
		t.Fatalf("byName.GUID = %q, want {31B2F340-016D-11D2-945F-00C04FB984F9}", byName.GUID)
	}

	policy, err := client.GetWithSYSVOL(ctx, "Default Domain Policy")
	if err != nil {
		t.Fatalf("GetWithSYSVOL() error: %v", err)
	}
	if policy.SYSVOL.CoreEngine == nil || policy.SYSVOL.CoreEngine.Version != "65537" {
		t.Fatalf("unexpected CoreEngine: %+v", policy.SYSVOL.CoreEngine)
	}
	if len(policy.SYSVOL.SecuritySettings) != 1 || policy.SYSVOL.SecuritySettings[0].Value != "14" {
		t.Fatalf("unexpected SecuritySettings: %+v", policy.SYSVOL.SecuritySettings)
	}

	allPolicies, err := client.ListWithSYSVOL(ctx)
	if err != nil {
		t.Fatalf("ListWithSYSVOL() error: %v", err)
	}
	if len(allPolicies) != 2 {
		t.Fatalf("len(ListWithSYSVOL()) = %d, want 2", len(allPolicies))
	}
}

func TestClientOverridesSkipRootDSE(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	querier := &stubQuerier{entries: sampleGPOEntries()}
	client := NewClientWithQuerier(
		querier,
		WithDomainBase("DC=example,DC=com"),
		WithDomain("example.com"),
		WithFileStore(gpo.FSStore(sampleSYSVOLFS())),
	)

	if _, err := client.ListWithSYSVOL(ctx); err != nil {
		t.Fatalf("ListWithSYSVOL() error: %v", err)
	}
	if querier.rootDSECalls != 0 {
		t.Fatalf("rootDSECalls = %d, want 0 when overrides provided", querier.rootDSECalls)
	}
}

func TestDomainDNToDNS(t *testing.T) {
	t.Parallel()

	got, err := domainDNToDNS("DC=Corp,DC=Example,DC=COM")
	if err != nil {
		t.Fatalf("domainDNToDNS() error: %v", err)
	}
	if got != "corp.example.com" {
		t.Fatalf("domainDNToDNS() = %q, want corp.example.com", got)
	}
	if _, err := domainDNToDNS("CN=Users,OU=Org"); err == nil {
		t.Fatal("expected error for DN without DC components")
	}
	if _, err := domainDNToDNS("not a valid dn"); err == nil {
		t.Fatal("expected error for malformed DN")
	}
}

func TestClientContinueOnErrorAndInvalidDomainBase(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	querier := &stubQuerier{entries: sampleGPOEntries()}

	// Only populate SYSVOL for one of the two GPOs (simulating an orphaned GPO).
	partialFS := fstest.MapFS{
		"example.com/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/GPT.INI": &fstest.MapFile{
			Data: []byte("[General]\r\nVersion=65537\r\n"),
		},
	}

	strict := NewClientWithQuerier(querier, WithFileStore(gpo.FSStore(partialFS)))
	if _, err := strict.ListWithSYSVOL(ctx); err == nil {
		t.Fatal("expected strict ListWithSYSVOL to fail on missing SYSVOL directory")
	}

	resilient := NewClientWithQuerier(querier, WithFileStore(gpo.FSStore(partialFS)), WithContinueOnError(true))
	policies, err := resilient.ListWithSYSVOL(ctx)
	if err != nil {
		t.Fatalf("resilient ListWithSYSVOL() error: %v", err)
	}
	if len(policies) != 2 {
		t.Fatalf("len(policies) = %d, want 2", len(policies))
	}
	if policies[0].SYSVOL.Error == "" {
		t.Fatal("expected orphaned GPO to record SYSVOL.Error")
	}
	if policies[1].SYSVOL.Error != "" || policies[1].SYSVOL.CoreEngine == nil {
		t.Fatalf("expected healthy GPO to parse cleanly, got %+v", policies[1].SYSVOL)
	}
	if len(policies[1].SYSVOL.Files) != 1 || policies[1].SYSVOL.Files[0].RawXML != "" {
		t.Fatalf("expected non-XML GPT.INI to leave RawXML empty, got %+v", policies[1].SYSVOL.Files)
	}

	badBase := NewClientWithQuerier(querier, WithDomainBase("not-a-valid-dn"))
	if _, err := badBase.Domain(ctx); err == nil {
		t.Fatal("expected malformed WithDomainBase to fail fast")
	}
}

type blockingStore struct {
	inner     gpo.FileStore
	started   chan struct{}
	release   chan struct{}
	readCount atomic.Int32
}

type admissionStore struct {
	entered chan string
	release chan struct{}
}

func (s *admissionStore) ReadDir(ctx context.Context, path string) ([]gpo.DirEntry, error) {
	select {
	case s.entered <- path:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case <-s.release:
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *admissionStore) ReadFile(context.Context, string) ([]byte, error) {
	return nil, errors.New("unexpected read")
}

func TestSYSVOLClientWideAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &admissionStore{entered: make(chan string, 4), release: make(chan struct{})}
		client := NewClientWithQuerier(nil, WithDomainBase("DC=example,DC=com"), WithDomain("example.com"), WithFileStore(store), WithConcurrency(1))
		const first = "{31B2F340-016D-11D2-945F-00C04FB984F9}"
		const second = "{6AC1786C-016F-11D2-945F-00C04FB984F9}"
		firstDone := make(chan error, 1)
		go func() { _, err := client.FetchSYSVOL(t.Context(), first); firstDone <- err }()
		<-store.entered

		ctx, cancel := context.WithCancel(t.Context())
		queued := make(chan error, 1)
		go func() { _, err := client.FetchSYSVOL(ctx, second); queued <- err }()
		synctest.Wait()
		select {
		case path := <-store.entered:
			t.Fatalf("second distinct fetch bypassed admission: %s", path)
		default:
		}
		cancel()
		if err := <-queued; !errors.Is(err, context.Canceled) {
			t.Fatalf("queued cancellation: %v", err)
		}

		listDone := make(chan error, 1)
		go func() {
			_, err := client.fetchPoliciesConcurrently(t.Context(), store, "example.com", []gpo.GPO{{GUID: second}})
			listDone <- err
		}()
		synctest.Wait()
		select {
		case path := <-store.entered:
			t.Fatalf("list worker bypassed shared admission: %s", path)
		default:
		}
		close(store.release)
		if err := <-firstDone; err != nil {
			t.Fatal(err)
		}
		if err := <-listDone; err != nil {
			t.Fatal(err)
		}
	})
}

func TestSYSVOLPendingCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &admissionStore{entered: make(chan string, 1), release: make(chan struct{})}
		client := NewClientWithQuerier(nil, WithDomainBase("DC=example,DC=com"), WithDomain("example.com"), WithFileStore(store), WithConcurrency(1))
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, maxSYSVOLFlights+1)
		guid := func(i int) string { return fmt.Sprintf("{%08X-016D-11D2-945F-00C04FB984F9}", i) }
		for i := range maxSYSVOLFlights {
			go func() { _, err := client.FetchSYSVOL(ctx, guid(i)); done <- err }()
		}
		synctest.Wait()
		if pending, _ := client.sysvolFlight.Snapshot(); pending != maxSYSVOLFlights {
			cancel()
			t.Fatalf("pending = %d, want %d", pending, maxSYSVOLFlights)
		}
		if _, err := client.FetchSYSVOL(ctx, guid(maxSYSVOLFlights)); !errors.Is(err, ErrSYSVOLCapacity) {
			cancel()
			t.Fatalf("excess fetch: %v", err)
		}
		go func() { _, err := client.FetchSYSVOL(ctx, guid(0)); done <- err }()
		synctest.Wait()
		if pending, waiters := client.sysvolFlight.Snapshot(); pending != maxSYSVOLFlights || waiters != maxSYSVOLFlights+1 {
			cancel()
			t.Fatalf("coalescing at capacity: pending=%d waiters=%d", pending, waiters)
		}
		cancel()
		for range maxSYSVOLFlights + 1 {
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled fetch: %v", err)
			}
		}
	})
}

func (b *blockingStore) ReadDir(ctx context.Context, relPath string) ([]gpo.DirEntry, error) {
	if b.readCount.Add(1) == 1 && b.started != nil {
		close(b.started)
	}
	if b.release != nil {
		select {
		case <-b.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return b.inner.ReadDir(ctx, relPath)
}

func (b *blockingStore) ReadFile(ctx context.Context, relPath string) ([]byte, error) {
	return b.inner.ReadFile(ctx, relPath)
}

func TestClientFetchSYSVOLCoalescingAndCancellation(t *testing.T) {
	t.Parallel()

	store := &blockingStore{
		inner:   gpo.FSStore(sampleSYSVOLFS()),
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	querier := &stubQuerier{entries: sampleGPOEntries()}
	client := NewClientWithQuerier(
		querier,
		WithDomainBase("DC=example,DC=com"),
		WithDomain("example.com"),
		WithFileStore(store),
		WithConcurrency(2),
	)

	const callers = 4
	results := make([]gpo.SYSVOLDetails, callers)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = client.FetchSYSVOL(context.Background(), "{6AC1786C-016F-11D2-945F-00C04FB984F9}")
		}(i)
	}
	<-store.started
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, waiters := client.sysvolFlight.Snapshot(); waiters == callers {
			break
		}
		if time.Now().After(deadline) {
			close(store.release)
			t.Fatal("timed out waiting for all callers to join sysvolFlight")
		}
		time.Sleep(time.Millisecond)
	}
	close(store.release)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d FetchSYSVOL error: %v", i, err)
		}
		if results[i].CoreEngine == nil || results[i].CoreEngine.Version != "1" {
			t.Fatalf("caller %d unexpected CoreEngine: %+v", i, results[i].CoreEngine)
		}
	}
	if got := store.readCount.Load(); got != 1 {
		t.Fatalf("expected coalesced FetchSYSVOL to invoke ReadDir once, got %d", got)
	}
	// Mutating one caller's result must not affect another caller's clone.
	results[0].Files[0].Path = "mutated"
	if results[1].Files[0].Path == "mutated" {
		t.Fatal("shared FetchSYSVOL results aliased mutable Files slice")
	}

	// ListWithSYSVOL with ContinueOnError must still abort on context cancellation.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancelStore := &blockingStore{
		inner:   gpo.FSStore(sampleSYSVOLFS()),
		release: make(chan struct{}),
	}
	resilient := NewClientWithQuerier(
		querier,
		WithDomainBase("DC=example,DC=com"),
		WithDomain("example.com"),
		WithFileStore(cancelStore),
		WithContinueOnError(true),
	)
	cancel()
	if _, err := resilient.ListWithSYSVOL(cancelCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from ListWithSYSVOL even with ContinueOnError, got %v", err)
	}
}

func TestClientGuardsCancellationCloseAndPooledStoreLifecycle(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	unconfigured := NewClient(nil)
	if _, err := unconfigured.DomainBase(ctx); err == nil {
		t.Fatal("expected error from unconfigured Client.DomainBase")
	}
	if _, err := unconfigured.Domain(ctx); err == nil {
		t.Fatal("expected error from unconfigured Client.Domain")
	}

	domainOnly := NewClientWithQuerier(nil, WithDomain("  Example.COM  "), WithFileStore(gpo.FSStore(sampleSYSVOLFS())))
	if gotDom, err := domainOnly.Domain(ctx); err != nil || gotDom != "example.com" {
		t.Fatalf("WithDomain canonicalization = %q, %v", gotDom, err)
	}
	if _, err := domainOnly.DomainBase(ctx); err == nil {
		t.Fatal("expected error from DomainBase when only WithDomain is configured")
	}
	if details, err := domainOnly.FetchSYSVOL(ctx, "{31B2F340-016D-11D2-945F-00C04FB984F9}"); err != nil || details.CoreEngine == nil {
		t.Fatalf("FetchSYSVOL with WithDomain+WithFileStore = %+v, %v", details, err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := domainOnly.Domain(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on cached Domain(canceled), got %v", err)
	}

	var nilClient *Client
	if err := nilClient.Close(); err != nil {
		t.Fatalf("nil Client.Close() = %v, want nil", err)
	}

	// Verify pooledStore reference counting, active-lease Client.Close, and closed-store skipping.
	psClient := NewClientWithQuerier(nil, WithDomain("example.com"))
	psClient.pooled = &pooledStore{store: &Store{}} // closed store must not be leased
	if leased, _, err := psClient.tryLeasePooledStore(); err != nil || leased != nil {
		t.Fatalf("expected closed pooled store to be skipped, got %v, %v", leased, err)
	}
	activeStore := WrapShare(nil)
	activeStore.closed = false
	psClient.pooled = &pooledStore{store: activeStore, refs: 1}
	if err := psClient.Close(); err != nil {
		t.Fatalf("psClient.Close() with active ref error: %v", err)
	}
	if !activeStore.isClosed() {
		t.Fatal("expected Client.Close() to close pooled Store even when refs > 0")
	}

	// Verify stale cached RootDSE host invalidation and failover refresh in OpenSYSVOL.
	failoverQ := &failoverHostQuerier{hosts: []string{"dc01.example.com", "dc02.example.com"}}
	failoverClient := NewClientWithQuerier(
		failoverQ,
		WithCredentials(&kerberos.Credentials{}),
	)
	if _, err := failoverClient.Domain(ctx); err != nil {
		t.Fatalf("failoverClient.Domain() error: %v", err)
	}
	if failoverClient.resolvedHost != "dc01.example.com" {
		t.Fatalf("initial resolvedHost = %q, want dc01.example.com", failoverClient.resolvedHost)
	}
	_, dialErr := failoverClient.OpenSYSVOL(ctx)
	if dialErr == nil || !strings.Contains(dialErr.Error(), "across 2 DCs") {
		t.Fatalf("expected failover across dc01 and refreshed dc02, got %v", dialErr)
	}
	if failoverQ.idx != 2 {
		t.Fatalf("expected RootDSE refresh query after dc01 failure, idx = %d, want 2", failoverQ.idx)
	}
	if failoverClient.resolvedHost != "" {
		t.Fatalf("expected failed dc02 to be evicted from resolvedHost, got %q", failoverClient.resolvedHost)
	}

	if err := domainOnly.Close(); err != nil {
		t.Fatalf("Client.Close() error: %v", err)
	}
	if err := domainOnly.Close(); err != nil {
		t.Fatalf("second Client.Close() error: %v", err)
	}
	if _, err := domainOnly.Domain(ctx); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("expected closed error after Client.Close, got %v", err)
	}
}

type failoverHostQuerier struct {
	hosts []string
	idx   int
}

func (f *failoverHostQuerier) Query(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
	host := f.hosts[min(f.idx, len(f.hosts)-1)]
	f.idx++
	return []adldap.Entry{{
		Attributes: []adldap.Attribute{
			{Name: schema.RootDSEDefaultNamingContext, Values: [][]byte{[]byte("DC=example,DC=com")}},
			{Name: schema.RootDSEDNSHostName, Values: [][]byte{[]byte(host)}},
		},
	}}, nil
}
