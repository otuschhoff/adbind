package kerberos

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/otuschhoff/adbind/ad/internal/credential"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestResolveFileCCache(t *testing.T) {
	dir := privateCacheTestDir(t)
	profile := filepath.Join(dir, "krb5.conf")
	t.Setenv("KRB5_CONFIG", profile)
	t.Setenv("KRB5CCNAME", "DIR:/unsupported")
	override := filepath.Join(dir, "override")
	if got, err := ResolveFileCCache("FILE:" + override); err != nil || got != override {
		t.Fatal(got, err)
	}
	if _, err := ResolveFileCCache("relative"); !errors.Is(err, ErrCCacheDestination) {
		t.Fatalf("relative override err = %v, want ErrCCacheDestination", err)
	}
	if _, err := ResolveFileCCache("FILE:relative"); !errors.Is(err, ErrCCacheDestination) {
		t.Fatalf("FILE:relative override err = %v, want ErrCCacheDestination", err)
	}
	if _, err := ResolveFileCCache(""); !errors.Is(err, ErrCCacheDestination) {
		t.Fatal(err)
	}
	t.Setenv("KRB5CCNAME", override)
	if got, err := ResolveFileCCache(""); err != nil || got != override {
		t.Fatal(got, err)
	}
	if _, err := os.Stat(override); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("resolving created a cache", err)
	}
	t.Setenv("KRB5CCNAME", "")
	wantDefault := fmt.Sprintf("/tmp/krb5cc_%d", os.Geteuid())
	_, statBeforeErr := os.Stat(wantDefault)
	writeCacheTestFile(t, profile, []byte("[libdefaults]\n default_realm = EXAMPLE.TEST\n"))
	if got, err := ResolveFileCCache(""); err != nil || got != wantDefault {
		t.Fatalf("expected default fallback %q, got %q (%v)", wantDefault, got, err)
	}
	if errors.Is(statBeforeErr, os.ErrNotExist) {
		if _, err := os.Stat(wantDefault); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("resolving default fallback created a cache file", err)
		}
	}
	for _, profileText := range []string{
		"[libdefaults]\n default_ccache_name = KEYRING:persistent:%{uid}\n",
		"[libdefaults]\n default_ccache_name = FILE:/tmp/%{unknown}\n",
		"[libdefaults]\n default_ccache_name = FILE:relative\n",
		"include /nonexistent/profile\n[libdefaults]\n default_ccache_name = FILE:/override\n",
		"includedir /nonexistent/krb5.conf.d\n[libdefaults]\n default_realm = EXAMPLE.TEST\n",
		"module /usr/lib/krb5/profile.so\n[libdefaults]\n default_realm = EXAMPLE.TEST\n",
	} {
		writeCacheTestFile(t, profile, []byte(profileText))
		if _, err := ResolveFileCCache(""); !errors.Is(err, ErrCCacheDestination) {
			t.Errorf("unsupported/unresolved profile was accepted: %v", err)
		}
	}
	writeCacheTestFile(t, profile, []byte("[libdefaults]\n default_ccache_name = FILE:"+dir+"/cc_%{euid}\n"))
	want := filepath.Join(dir, fmt.Sprintf("cc_%d", os.Geteuid()))
	if got, err := ResolveFileCCache(""); err != nil || got != want {
		t.Fatal(got, err)
	}
}

func TestResolveFileCCacheDetailed(t *testing.T) {
	dir := privateCacheTestDir(t)
	profile := filepath.Join(dir, "krb5.conf")
	override := filepath.Join(dir, "override")
	wantDefault := fmt.Sprintf("/tmp/krb5cc_%d", os.Geteuid())
	t.Setenv("KRB5_CONFIG", profile)
	t.Setenv("KRB5CCNAME", "")

	// Override cases.
	if res, err := ResolveFileCCacheDetailed("FILE:" + override); err != nil ||
		res.Source != CCacheSourceOverride || res.Path != override || res.Reason != "" {
		t.Fatalf("override FILE failed: %+v %v", res, err)
	}
	if res, err := ResolveFileCCacheDetailed("KCM:1000"); !errors.Is(err, ErrCCacheDestination) ||
		res.Source != CCacheSourceOverride || res.Path != "" || res.Reason != "unsupported_scheme:KCM" {
		t.Fatalf("override KCM: %+v %v", res, err)
	}
	for _, relOverride := range []string{"relative/path", "FILE:relative", "FILE:./relative"} {
		if res, err := ResolveFileCCacheDetailed(relOverride); !errors.Is(err, ErrCCacheDestination) ||
			res.Source != CCacheSourceOverride || res.Path != "" || res.Reason != "relative_path" {
			t.Fatalf("override %q: got %+v %v, want Source=override Reason=relative_path ErrCCacheDestination", relOverride, res, err)
		}
	}

	// KRB5CCNAME cases.
	for _, tc := range []struct {
		env    string
		wantOK bool
		reason string
	}{
		{"FILE:" + override, true, ""},
		{override, true, ""},
		{"KCM:", false, "unsupported_scheme:KCM"},
		{"DIR:/tmp/ccdir", false, "unsupported_scheme:DIR"},
		{"KEYRING:persistent:1000", false, "unsupported_scheme:KEYRING"},
		{"FILE:relative", false, "relative_path"},
	} {
		t.Setenv("KRB5CCNAME", tc.env)
		res, err := ResolveFileCCacheDetailed("")
		if tc.wantOK {
			if err != nil || res.Source != CCacheSourceKRB5CCNAME || res.Path != override || res.Reason != "" {
				t.Fatalf("KRB5CCNAME=%q: %+v %v", tc.env, res, err)
			}
			continue
		}
		if !errors.Is(err, ErrCCacheDestination) || res.Source != CCacheSourceKRB5CCNAME || res.Path != "" || res.Reason != tc.reason {
			t.Fatalf("KRB5CCNAME=%q: got %+v %v, want reason %q", tc.env, res, err, tc.reason)
		}
	}

	// Explicit KRB5_CONFIG pointing to a missing file must fail closed (no fallback).
	t.Setenv("KRB5CCNAME", "")
	if res, err := ResolveFileCCacheDetailed(""); !errors.Is(err, ErrCCacheDestination) ||
		res.Source != CCacheSourceKRB5Config || res.Path != "" || res.Reason != "krb5_conf_unreadable" {
		t.Fatalf("missing explicit KRB5_CONFIG: %+v %v", res, err)
	}

	// Valid krb5.conf without default_ccache_name falls back to /tmp/krb5cc_<euid>.
	_, statBeforeErr := os.Stat(wantDefault)
	writeCacheTestFile(t, profile, []byte("[libdefaults]\n default_realm = EXAMPLE.TEST\n"))
	if res, err := ResolveFileCCacheDetailed(""); err != nil ||
		res.Source != CCacheSourceDefault || res.Path != wantDefault || res.Reason != "" {
		t.Fatalf("krb5.conf without default_ccache_name: got %+v %v, want default %q", res, err, wantDefault)
	}
	if errors.Is(statBeforeErr, os.ErrNotExist) {
		if _, err := os.Stat(wantDefault); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("ResolveFileCCacheDetailed created default cache file", err)
		}
	}

	// KRB5_CONFIG unset and missing default /etc/krb5.conf falls back to /tmp/krb5cc_<euid>.
	t.Setenv("KRB5_CONFIG", "")
	missingDefault := filepath.Join(dir, "nonexistent-krb5.conf")
	if res, err := resolveFileCCacheWithDefaultProfile("", missingDefault); err != nil ||
		res.Source != CCacheSourceDefault || res.Path != wantDefault || res.Reason != "" {
		t.Fatalf("missing default /etc/krb5.conf: got %+v %v, want default %q", res, err, wantDefault)
	}
	// Existing unreadable default /etc/krb5.conf (e.g. directory instead of regular file) must fail closed.
	if res, err := resolveFileCCacheWithDefaultProfile("", dir); !errors.Is(err, ErrCCacheDestination) ||
		res.Source != CCacheSourceKRB5Config || res.Path != "" || res.Reason != "krb5_conf_unreadable" {
		t.Fatalf("unreadable default profile: got %+v %v", res, err)
	}

	// Fail-closed KRB5_CONFIG cases (must not fall back).
	t.Setenv("KRB5_CONFIG", profile)
	for _, tc := range []struct {
		name    string
		content string
		reason  string
	}{
		{"missing include", "include /nonexistent/krb5.conf.d/extra\n[libdefaults]\n default_ccache_name = FILE:/tmp/cc\n", "krb5_conf_unreadable"},
		{"missing includedir", "includedir /nonexistent/krb5.conf.d\n[libdefaults]\n default_realm = EXAMPLE.TEST\n", "krb5_conf_unreadable"},
		{"module directive", "module /usr/lib/krb5/profile.so\n[libdefaults]\n default_realm = EXAMPLE.TEST\n", "krb5_conf_unsupported_directive"},
		{"unknown token", "[libdefaults]\n default_ccache_name = FILE:/tmp/cc_%{unknown}\n", "token_expansion_failed"},
		{"unsupported scheme", "[libdefaults]\n default_ccache_name = KCM:\n", "unsupported_scheme:KCM"},
		{"relative", "[libdefaults]\n default_ccache_name = FILE:relative\n", "relative_path"},
		{"malformed", "[libdefaults]\n clockskew = not-a-number\n", "krb5_conf_invalid"},
	} {
		writeCacheTestFile(t, profile, []byte(tc.content))
		res, err := ResolveFileCCacheDetailed("")
		if !errors.Is(err, ErrCCacheDestination) || res.Source != CCacheSourceKRB5Config || res.Path != "" || res.Reason != tc.reason {
			t.Fatalf("KRB5_CONFIG %s: got %+v %v, want reason %q", tc.name, res, err, tc.reason)
		}
	}

	// includedir drop-in setting KCM: must be honored and fail closed (no fallback).
	includeDir := filepath.Join(dir, "krb5_conf_d")
	if err := os.Mkdir(includeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(includeDir, "01-ccache")
	writeCacheTestFile(t, dropIn, []byte("[libdefaults]\n default_ccache_name = KCM:\n"))
	writeCacheTestFile(t, profile, []byte("includedir "+includeDir+"\n[libdefaults]\n default_realm = EXAMPLE.TEST\n"))
	if res, err := ResolveFileCCacheDetailed(""); !errors.Is(err, ErrCCacheDestination) ||
		res.Source != CCacheSourceKRB5Config || res.Path != "" || res.Reason != "unsupported_scheme:KCM" {
		t.Fatalf("includedir KCM drop-in: got %+v %v", res, err)
	}

	// includedir drop-in setting FILE: is resolved cleanly.
	dropInPath := filepath.Join(dir, "dropin_cc")
	writeCacheTestFile(t, dropIn, []byte("[libdefaults]\n default_ccache_name = FILE:"+dropInPath+"\n"))
	if res, err := ResolveFileCCacheDetailed(""); err != nil ||
		res.Source != CCacheSourceKRB5Config || res.Path != dropInPath || res.Reason != "" {
		t.Fatalf("includedir FILE drop-in: got %+v %v", res, err)
	}

	// Relative KRB5_CONFIG must fail closed.
	t.Setenv("KRB5_CONFIG", "relative/krb5.conf")
	if res, err := ResolveFileCCacheDetailed(""); !errors.Is(err, ErrCCacheDestination) ||
		res.Source != CCacheSourceKRB5Config || res.Path != "" || res.Reason != "krb5_conf_invalid_path" {
		t.Fatalf("relative KRB5_CONFIG: got %+v %v", res, err)
	}

	t.Setenv("KRB5_CONFIG", profile)
	writeCacheTestFile(t, profile, []byte("[libdefaults]\n default_ccache_name = FILE:"+dir+"/cc_%{euid}\n"))
	want := filepath.Join(dir, fmt.Sprintf("cc_%d", os.Geteuid()))
	if res, err := ResolveFileCCacheDetailed(""); err != nil ||
		res.Source != CCacheSourceKRB5Config || res.Path != want || res.Reason != "" {
		t.Fatalf("valid KRB5_CONFIG: %+v %v", res, err)
	}
}

func TestSaveTGTInitialSnapshot(t *testing.T) {
	for _, selector := range []string{"configured", "override"} {
		t.Run(selector, func(t *testing.T) {
			dir := privateCacheTestDir(t)
			path := filepath.Join(dir, "ccache")
			profile := filepath.Join(dir, "krb5.conf")
			t.Setenv("KRB5_CONFIG", profile)
			t.Setenv("KRB5CCNAME", "")
			writeCacheTestFile(t, profile, []byte("[libdefaults]\n default_ccache_name = FILE:"+path+"\n"))
			override := ""
			if selector == "override" {
				override = "FILE:" + path
			}
			destination, resolveErr := ResolveFileCCache(override)
			if resolveErr != nil {
				t.Fatal(resolveErr)
			}
			owner, peer := passwordFixture(t)
			lease := acquireCacheTestLease(t, owner)
			lease.Release()
			if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatal("acquire and release wrote a cache", statErr)
			}
			if saveErr := lease.SaveTGT(t.Context(), destination); !errors.Is(saveErr, ErrClosed) {
				t.Fatal(saveErr)
			}
			lease = acquireCacheTestLease(t, owner)
			const spn = "ldap/dc.example.test"
			if _, ticketErr := lease.ServiceTicket(t.Context(), spn); ticketErr != nil {
				t.Fatal(ticketErr)
			}
			original, _, marshalErr := lease.value.MarshalInitialTGT()
			if marshalErr != nil {
				t.Fatal("missing initial snapshot")
			}
			defer clear(original)
			before := peer.requests.Load()
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if err := lease.SaveTGT(ctx, destination); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if err := lease.SaveTGT(t.Context(), "FILE:"+destination); err != nil {
				t.Fatal(err)
			}
			if err := lease.SaveTGT(t.Context(), destination); !errors.Is(err, ErrCCacheExists) {
				t.Fatal(err)
			}
			if _, err := lease.ServiceTicket(t.Context(), spn); err != nil || peer.requests.Load() != before {
				t.Fatal("save contacted KDC or disrupted the active lease", err)
			}
			lease.Release()
			if err := owner.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() {
				t.Fatal("not a private regular file", err)
			}
			var stat unix.Stat_t
			if err := unix.Stat(path, &stat); err != nil || int(stat.Uid) != os.Geteuid() {
				t.Fatal("wrong owner", err)
			}
			onDisk := readCacheTestFile(t, path)
			defer clear(onDisk)
			if !bytes.Equal(original, onDisk) {
				t.Fatal("serialized cache differs from initial snapshot")
			}
			var cache credentials.CCache
			if err := cache.Unmarshal(onDisk); err != nil {
				t.Fatal("cannot read stored backend cache")
			}
			defer credential.EraseCredentialExport(&cache)
			if entries := cache.GetEntries(); len(entries) != 1 ||
				entries[0].Server.PrincipalName.PrincipalNameString() != "krbtgt/EXAMPLE.TEST" ||
				cache.GetClientPrincipalName().PrincipalNameString() != "alice" {
				t.Fatal("cache does not contain only the original principal's TGT")
			}
			cacheOwner := sourceOwner(t, Options{
				Source: SourceCCache, CCache: destination,
				KDCProvider: owner.options.KDCProvider, DialContext: peer.dial,
			})
			reopened := acquireCacheTestLease(t, cacheOwner)
			if peer.requests.Load() != before {
				t.Fatal("cache-only acquisition contacted the KDC")
			}
			if err := reopened.SaveTGT(t.Context(), filepath.Join(dir, "another")); !errors.Is(err, ErrCCacheUnsupported) {
				t.Fatal(err)
			}
			if _, err := reopened.ServiceTicket(t.Context(), spn); err != nil || peer.requests.Load() != before+1 {
				t.Fatal("reopened cache did not obtain an LDAP ticket using only its TGT", err)
			}
		})
	}
}

func TestFileCCacheRefusesExistingAndUnsafe(t *testing.T) {
	dir := privateCacheTestDir(t)
	owner, _ := passwordFixture(t)
	lease := acquireCacheTestLease(t, owner)
	other := credentials.NewCCache(types.NewPrincipalName(1, "other"), "EXAMPLE.TEST")
	wrongPrincipal, err := other.Marshal()
	if err != nil {
		t.Fatal("cannot construct wrong-principal fixture")
	}
	for name, data := range map[string][]byte{"other-principal": wrongPrincipal, "malformed": []byte("not a cache")} {
		path := filepath.Join(dir, name)
		writeCacheTestFile(t, path, data)
		if err := lease.SaveTGT(t.Context(), path); !errors.Is(err, ErrCCacheExists) {
			t.Fatal(err)
		}
		if !bytes.Equal(data, readCacheTestFile(t, path)) {
			t.Fatal("existing data was changed")
		}
	}
	link := filepath.Join(dir, "link")
	target := filepath.Join(dir, "missing")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	public := filepath.Join(dir, "public")
	writeCacheTestFile(t, public, []byte("old"))
	if err := os.Chmod(public, 0o644); err != nil { // #nosec G302 -- Deliberately unsafe disposable fixture.
		t.Fatal(err)
	}
	for _, path := range []string{link, fifo, dir, public} {
		if err := lease.SaveTGT(t.Context(), path); !errors.Is(err, ErrCCacheExists) {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("symlink was followed", err)
	}
	unsafeDir := filepath.Join(dir, "writable")
	if err := os.Mkdir(unsafeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unsafeDir, 0o777); err != nil { // #nosec G302 -- Deliberately unsafe disposable fixture.
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(unsafeDir, "cc"), filepath.Join(link, "cc")} {
		if err := lease.SaveTGT(t.Context(), path); !errors.Is(err, ErrCCacheUnsafe) {
			t.Fatal(err)
		}
	}
}

func TestFileCCachePublicationBoundary(t *testing.T) {
	dir := privateCacheTestDir(t)
	path := filepath.Join(dir, "ccache")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, err := writeLeaseCCache(ctx, path, cacheWrite{data: []byte("new")}, func(func() error) error {
		cancel()
		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("pre-publication cancellation left a file", err)
	}
	old := []byte("concurrent writer")
	_, err = writeLeaseCCache(t.Context(), path, cacheWrite{data: []byte("new")}, func(publish func() error) error {
		writeCacheTestFile(t, path, old)
		return publish()
	})
	if !errors.Is(err, ErrCCacheExists) || !bytes.Equal(old, readCacheTestFile(t, path)) {
		t.Fatal("publication clobbered an intervening destination", err)
	}
	owner, _ := passwordFixture(t)
	lease := acquireCacheTestLease(t, owner)
	if err := lease.SaveTGT(t.Context(), filepath.Join(dir, "missing", "cc")); !errors.Is(err, ErrCCachePublish) {
		t.Fatal(err)
	}
	racePath := filepath.Join(dir, "race")
	var writers sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		writers.Go(func() { results <- lease.SaveTGT(t.Context(), racePath) })
	}
	writers.Wait()
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, ErrCCacheExists) {
		t.Fatal("expected exactly one winner", first, second)
	}
}

func acquireCacheTestLease(t *testing.T, owner *Credentials) *Lease {
	t.Helper()
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.Release)
	return lease
}

func privateCacheTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- Private directory requires search permission.
		t.Fatal(err)
	}
	return dir
}

func writeCacheTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readCacheTestFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- Disposable test fixture path.
	if err != nil {
		t.Fatal(err)
	}
	return data
}
