package kerberos

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/otuschhoff/gokrb5/v8/credentials"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

func TestCCacheUpdatePolicies(t *testing.T) {
	dir := privateCacheTestDir(t)
	owner, peer := passwordFixture(t)
	lease := acquireCacheTestLease(t, owner)
	before := peer.requests.Load()
	initial := initialCacheForUpdate(t, lease)
	for _, tt := range []struct {
		name   string
		policy CCacheWritePolicy
		ages   []time.Duration
		exists bool
		want   CCacheWriteResult
	}{
		{name: "create", policy: CCacheCreateOrMerge, want: CCacheCreated},
		{name: "add", policy: CCacheCreateOrMerge, exists: true, want: CCacheUpdated},
		{
			name: "expired duplicates", policy: CCacheCreateOrMerge, exists: true,
			ages: []time.Duration{-24 * time.Hour, -48 * time.Hour}, want: CCacheUpdated,
		},
		{
			name: "newer usable", policy: CCacheCreateOrMerge, exists: true,
			ages: []time.Duration{time.Minute}, want: CCacheUnchanged,
		},
		{
			name: "newer plus expired", policy: CCacheCreateOrMerge, exists: true,
			ages: []time.Duration{-24 * time.Hour, time.Minute}, want: CCacheUpdated,
		},
		{
			name: "replace", policy: CCacheReplace, exists: true,
			ages: []time.Duration{time.Minute}, want: CCacheUpdated,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(dir, tt.name)
			var original []byte
			var unrelated []*credentials.Credential
			wantEnd := initial.Credentials[0].EndTime
			if tt.exists {
				cache := cacheWithUnrelatedRecords(t, initial.Credentials[0])
				unrelatedCount := len(cache.Credentials)
				for _, age := range tt.ages {
					entry := shiftedCCacheTGT(initial.Credentials[0], age)
					cache.Credentials = append(cache.Credentials, entry)
					if age > 0 && tt.policy == CCacheCreateOrMerge {
						wantEnd = entry.EndTime
					}
				}
				original = writeExternal(t, path, cache)
				unrelated = decodeUpdateFixture(t, original).Credentials[:unrelatedCount]
			}
			got, err := lease.SaveTGTWithPolicy(t.Context(), "FILE:"+path, tt.policy)
			if err != nil || got != tt.want {
				t.Fatalf("result %d, error %v; want %d", got, err, tt.want)
			}
			actual := readCacheTestFile(t, path)
			defer clear(actual)
			if tt.want == CCacheUnchanged && !bytes.Equal(actual, original) {
				t.Fatal("unchanged cache was rewritten")
			}
			result := decodeUpdateFixture(t, actual)
			if !tt.exists || tt.policy == CCacheReplace {
				unrelated = nil
			}
			if len(result.Credentials) != len(unrelated)+1 {
				t.Fatal("unexpected credential count")
			}
			for i, entry := range unrelated {
				if !reflect.DeepEqual(entry, result.Credentials[i]) {
					t.Fatal("an unrelated record changed")
				}
			}
			saved := result.Credentials[len(unrelated)]
			if !isHomeTGT(initial.DefaultPrincipal, saved) || !saved.EndTime.Equal(wantEnd) ||
				!bytes.Equal(saved.Ticket, initial.Credentials[0].Ticket) {
				t.Fatal("wrong TGT persisted")
			}
			if tt.name == "add" {
				runCCacheChild(t, path, "reopen")
			}
		})
	}
	if peer.requests.Load() != before {
		t.Fatal("saving generated KDC traffic")
	}
}

func TestCCacheUpdateRefusals(t *testing.T) {
	dir := privateCacheTestDir(t)
	owner, _ := passwordFixture(t)
	lease := acquireCacheTestLease(t, owner)
	initial := initialCacheForUpdate(t, lease)
	target := filepath.Join(dir, "target")
	valid := writeExternal(t, target, initial)
	for _, name := range []string{"symlink", "hardlink", "fifo", "directory", "public", "malformed", "bad-ticket", "unsupported", "wrong-realm", "wrong-name", "large"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name)
			want := ErrCCacheUnsafe
			var setupErr error
			var original []byte
			switch name {
			case "symlink":
				setupErr = os.Symlink(target, path)
			case "hardlink":
				setupErr = os.Link(target, path)
				t.Cleanup(func() { _ = os.Remove(path) })
			case "fifo":
				setupErr = unix.Mkfifo(path, 0o600)
			case "directory":
				setupErr = os.Mkdir(path, 0o700)
			case "public":
				writeCacheTestFile(t, path, valid)
				setupErr = os.Chmod(path, 0o644) // #nosec G302 -- Deliberate unsafe test fixture.
			case "large":
				writeCacheTestFile(t, path, nil)
				setupErr = os.Truncate(path, maxCCacheUpdateBytes+1)
				want = ErrCCacheInvalid
			default:
				original, want = rejectedCCacheFixture(t, name, initial, valid)
				writeCacheTestFile(t, path, original)
			}
			if setupErr != nil {
				t.Fatal(setupErr)
			}
			for _, policy := range []CCacheWritePolicy{CCacheCreateOrMerge, CCacheReplace} {
				got, err := lease.SaveTGTWithPolicy(t.Context(), path, policy)
				if got != 0 || !errors.Is(err, want) {
					t.Fatalf("policy %d: result %d, error %v; want %v", policy, got, err, want)
				}
			}
			if original != nil && !bytes.Equal(original, readCacheTestFile(t, path)) {
				t.Fatal("rejected cache changed")
			}
		})
	}
	missing := filepath.Join(dir, "missing")
	if got, err := lease.SaveTGTWithPolicy(t.Context(), missing, CCacheReplace); got != 0 || !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(got, err)
	}
	if got, err := lease.SaveTGTWithPolicy(t.Context(), target, 99); got != 0 || !errors.Is(err, ErrCCachePolicy) {
		t.Fatal(got, err)
	}
	if got, err := lease.SaveTGTWithPolicy(t.Context(), "relative", CCacheCreateOrMerge); got != 0 || !errors.Is(err, ErrCCacheDestination) {
		t.Fatal(got, err)
	}
	if !bytes.Equal(valid, readCacheTestFile(t, target)) {
		t.Fatal("target changed on refusal")
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	if got, err := lease.SaveTGTWithPolicy(t.Context(), filepath.Join(alias, "target"), CCacheCreateOrMerge); got != 0 || !errors.Is(err, ErrCCacheUnsafe) {
		t.Fatal(got, err)
	}
	owner.mu.Lock()
	owner.generation++
	owner.mu.Unlock()
	if got, err := lease.SaveTGTWithPolicy(t.Context(), target, CCacheReplace); got != 0 || !errors.Is(err, ErrCredentialsChanged) {
		t.Fatal(got, err)
	}
	if !bytes.Equal(valid, readCacheTestFile(t, target)) {
		t.Fatal("stale lease modified the destination")
	}
	lease.Release()
	if got, err := lease.SaveTGTWithPolicy(t.Context(), target, CCacheCreateOrMerge); got != 0 || !errors.Is(err, ErrClosed) {
		t.Fatal(got, err)
	}
}

func TestCCacheUpdatePublication(t *testing.T) {
	dir := privateCacheTestDir(t)
	path := filepath.Join(dir, "cache")
	owner, _ := passwordFixture(t)
	lease := acquireCacheTestLease(t, owner)
	initial := initialCacheForUpdate(t, lease)
	request := cacheWrite{data: encodeUpdateFixture(t, initial), policy: CCacheCreateOrMerge}
	old := writeExternal(t, path, cacheWithUnrelatedRecords(t, initial.Credentials[0]))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	got, err := writeLeaseCCache(ctx, path, request, func(func() error) error {
		cancel()
		return ctx.Err()
	})
	if got != 0 || !errors.Is(err, context.Canceled) || !bytes.Equal(old, readCacheTestFile(t, path)) {
		t.Fatal("pre-publication cancellation changed the cache", got, err)
	}
	got, err = writeLeaseCCache(t.Context(), path, request, func(func() error) error { return ErrCCachePublish })
	if got != 0 || !errors.Is(err, ErrCCachePublish) || !bytes.Equal(old, readCacheTestFile(t, path)) {
		t.Fatal("pre-publication failure changed the cache", got, err)
	}
	got, err = writeLeaseCCache(t.Context(), path, request, func(publish func() error) error {
		runCCacheChild(t, path, "conflict")
		if !bytes.Equal(old, readCacheTestFile(t, path)) {
			t.Fatal("staging changed the visible cache")
		}
		return publish()
	})
	if got != CCacheUpdated || err != nil {
		t.Fatal(got, err)
	}
	got, err = lease.SaveTGTWithPolicy(t.Context(), path, CCacheCreateOrMerge)
	if got != CCacheUnchanged || err != nil {
		t.Fatal("subsequent writer did not see committed cache", got, err)
	}
	changed := encodeUpdateFixture(t, initial)
	original := writeExternal(t, path, cacheWithUnrelatedRecords(t, initial.Credentials[0]))
	got, err = writeLeaseCCache(t.Context(), path, request, func(publish func() error) error {
		if !bytes.Equal(original, readCacheTestFile(t, path)) {
			t.Fatal("staging changed the visible cache")
		}
		writeExternal(t, path, initial)
		return publish()
	})
	if got != 0 || !errors.Is(err, ErrCCacheConflict) || !bytes.Equal(changed, readCacheTestFile(t, path)) {
		t.Fatal("intervening writer was overwritten", got, err)
	}
}

func TestCCacheUpdateAtomicReaders(t *testing.T) {
	dir := privateCacheTestDir(t)
	path := filepath.Join(dir, "cache")
	owner, _ := passwordFixture(t)
	lease := acquireCacheTestLease(t, owner)
	initial := initialCacheForUpdate(t, lease)
	old := writeExternal(t, path, cacheWithUnrelatedRecords(t, initial.Credentials[0]))
	next := encodeUpdateFixture(t, initial)
	start := make(chan struct{})
	fail := make(chan error, 1)
	var readers sync.WaitGroup
	readers.Go(func() {
		defer close(fail)
		<-start
		for range 200 {
			b, err := os.ReadFile(path) // #nosec G304 -- Disposable cache fixture.
			valid := bytes.Equal(b, old) || bytes.Equal(b, next)
			clear(b)
			if err != nil || !valid {
				fail <- errors.New("reader observed neither complete cache version")
				return
			}
		}
	})
	close(start)
	got, err := lease.SaveTGTWithPolicy(t.Context(), path, CCacheReplace)
	readers.Wait()
	if readErr := <-fail; readErr != nil {
		t.Fatal(readErr)
	}
	if got != CCacheUpdated || err != nil {
		t.Fatal(got, err)
	}
}

func runCCacheChild(t *testing.T, path, mode string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCCacheUpdateChild$") // #nosec G204 G702 -- Reexec the current test binary.
	cmd.Env = append(os.Environ(), "ADBIND_CCACHE_TEST_PATH="+path, "ADBIND_CCACHE_TEST_MODE="+mode)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cache subprocess: %v: %s", err, output)
	}
}

func TestCCacheUpdateChild(t *testing.T) {
	path := os.Getenv("ADBIND_CCACHE_TEST_PATH")
	switch os.Getenv("ADBIND_CCACHE_TEST_MODE") {
	case "reopen":
		owner := sourceOwner(t, Options{Source: SourceCCache, CCache: path})
		lease := acquireCacheTestLease(t, owner)
		id, err := lease.Identity()
		if err != nil || id.Principal != "alice@EXAMPLE.TEST" || id.Source != SourceCCache {
			t.Fatal("invalid cache-only identity", err)
		}
	case "conflict":
		owner, _ := passwordFixture(t)
		lease := acquireCacheTestLease(t, owner)
		got, err := lease.SaveTGTWithPolicy(t.Context(), path, CCacheCreateOrMerge)
		if got != 0 || !errors.Is(err, ErrCCacheConflict) {
			t.Fatal(got, err)
		}
	default:
		t.Skip("subprocess fixture only")
	}
}

func initialCacheForUpdate(t *testing.T, lease *Lease) *credentials.CCache {
	t.Helper()
	body, _, err := lease.value.MarshalInitialTGT()
	if err != nil {
		t.Fatal("initial TGT unavailable")
	}
	defer clear(body)
	return decodeUpdateFixture(t, body)
}

func decodeUpdateFixture(t *testing.T, body []byte) *credentials.CCache {
	t.Helper()
	cache := new(credentials.CCache)
	t.Cleanup(func() { clearCCacheUpdate(cache) })
	if cache.Unmarshal(body) != nil {
		t.Fatal("invalid synthetic cache")
	}
	return cache
}

func encodeUpdateFixture(t *testing.T, cache *credentials.CCache) []byte {
	t.Helper()
	body, err := cache.Marshal()
	if err != nil {
		t.Fatal("cannot encode synthetic cache")
	}
	t.Cleanup(func() { clear(body) })
	return body
}

func shiftedCCacheTGT(entry *credentials.Credential, shift time.Duration) *credentials.Credential {
	result := *entry
	result.EndTime = result.EndTime.Add(shift)
	if shift < 0 {
		result.AuthTime = result.AuthTime.Add(shift)
		result.StartTime = result.StartTime.Add(shift)
	}
	return &result
}

func cacheWithUnrelatedRecords(t *testing.T, tgt *credentials.Credential) *credentials.CCache {
	t.Helper()
	cache := credentials.NewCCache(tgt.Client.PrincipalName, tgt.Client.Realm)
	for _, name := range []string{"ldap/dc.example.test", "krbtgt/OTHER.TEST"} {
		var ticket messages.Ticket
		if ticket.Unmarshal(tgt.Ticket) != nil {
			t.Fatal("invalid synthetic ticket")
		}
		ticket.SName = types.NewPrincipalName(2, name)
		entry := *tgt
		entry.Server.PrincipalName = ticket.SName
		body, err := ticket.Marshal()
		if err != nil {
			t.Fatal("cannot encode synthetic ticket")
		}
		t.Cleanup(func() { clear(body) })
		entry.Ticket = body
		cache.Credentials = append(cache.Credentials, &entry)
	}
	if err := cache.SetConfig("test_config", "", "retain"); err != nil {
		t.Fatal("cannot create cache config", err)
	}
	return cache
}

func rejectedCCacheFixture(t *testing.T, name string, initial *credentials.CCache, valid []byte) ([]byte, error) {
	t.Helper()
	cache := *initial
	switch name {
	case "wrong-realm":
		cache.DefaultPrincipal.Realm = "OTHER.TEST"
	case "wrong-name":
		cache.DefaultPrincipal.PrincipalName = types.NewPrincipalName(1, "other")
	case "unsupported":
		return []byte{5, 2}, ErrCCacheInvalid
	case "bad-ticket":
		entry := *initial.Credentials[0]
		entry.Ticket = []byte("invalid ticket")
		cache.Credentials = []*credentials.Credential{&entry}
		return encodeUpdateFixture(t, &cache), ErrCCacheInvalid
	default:
		return valid[:len(valid)-1], ErrCCacheInvalid
	}
	return encodeUpdateFixture(t, &cache), ErrCCachePrincipalMismatch
}
