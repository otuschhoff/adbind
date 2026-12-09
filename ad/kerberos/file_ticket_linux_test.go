package kerberos

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v9/credentials"
)

func TestFILEServiceTicketWriteBack(t *testing.T) {
	const service = "ldap/dc.example.test"
	owner, peer := passwordFixture(t)
	owner.options.CCacheWriteBack = true
	lease := acquireCacheTestLease(t, owner)
	path := filepath.Join(privateCacheTestDir(t), "cache")
	if err := lease.SaveTGT(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	initial := readCacheTestFile(t, path)
	before := peer.requests.Load()
	reader := sourceOwner(t, Options{Source: SourceCCache, CCache: path})
	readerLease := acquireCacheTestLease(t, reader)
	ctx, err := lease.NewSecurityContext(t.Context(), service+"@EXAMPLE.TEST")
	if err != nil {
		t.Fatal(err)
	}
	if err := ctx.DeleteSecContext(); err != nil {
		t.Fatal(err)
	}
	appended := readCacheTestFile(t, path)
	cache := decodeUpdateFixture(t, appended)
	if !bytes.HasPrefix(appended, initial) || len(cache.Credentials) != 2 || peer.requests.Load() != before+1 {
		t.Fatal("expected exactly one TGS request and one appended record")
	}
	// This lease was acquired before the append and has no KDC provider.
	if ticket, err := readerLease.ServiceTicket(t.Context(), service); err != nil || ticket.Expires.IsZero() {
		t.Fatal("live FILE lookup did not reuse the appended ticket", err)
	}
	fresh := sourceOwner(t, Options{Source: SourceCCache, CCache: path, CCacheWriteBack: true})
	freshLease := acquireCacheTestLease(t, fresh)
	if _, err := freshLease.ServiceTicket(t.Context(), service); err != nil {
		t.Fatal("fresh FILE owner could not reuse the appended ticket", err)
	}
	if !bytes.Equal(appended, readCacheTestFile(t, path)) || peer.requests.Load() != before+1 {
		t.Fatal("cache hits mutated the file or queried the KDC")
	}
	runCCacheChild(t, path, "reopen")
	if os.Getenv("ADBIND_TEST_MIT_KLIST") == "1" {
		klist, err := exec.LookPath("klist")
		if err != nil {
			t.Skip("MIT klist is not installed")
		}
		cmd := exec.CommandContext(t.Context(), klist, "-c", "FILE:"+path) // #nosec G204 -- Opt-in reader of a synthetic fixture.
		out, err := cmd.Output()
		if err != nil || !bytes.Contains(out, []byte(service+"@EXAMPLE.TEST")) ||
			!bytes.Contains(out, []byte("krbtgt/EXAMPLE.TEST@EXAMPLE.TEST")) {
			t.Fatal("MIT klist did not list both the synthetic TGT and TGS", err)
		}
	}
}

func TestFILEServiceTicketWriteBackFromFILEAndFailure(t *testing.T) {
	owner, peer := passwordFixture(t)
	lease := acquireCacheTestLease(t, owner)
	path := filepath.Join(privateCacheTestDir(t), "cache")
	if err := lease.SaveTGT(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	var outcomes []observe.Outcome
	options := Options{
		Source: SourceCCache, CCache: path, CCacheWriteBack: true, KDCProvider: owner.options.KDCProvider,
		DialContext: owner.options.DialContext,
		Hooks: observe.Hooks{Observe: func(_ context.Context, event observe.Event) {
			if event.Operation == "ccache_write_back" {
				outcomes = append(outcomes, event.Outcome)
			}
		}},
	}
	fileLease := acquireCacheTestLease(t, sourceOwner(t, options))
	before := peer.requests.Load()
	if _, err := fileLease.ServiceTicket(t.Context(), "ldap/first.example.test"); err != nil {
		t.Fatal(err)
	}
	written := readCacheTestFile(t, path)
	if len(decodeUpdateFixture(t, written).Credentials) != 2 {
		t.Fatal("FILE-sourced lease did not append")
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	// A lock gives the same failure for privileged and unprivileged runs.
	dir, err := openCCacheParent(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(dir) }()
	_, closeReader, err := openLockedCCache(t.Context(), dir, filepath.Base(path), false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeReader()
	for range 2 {
		if _, err := fileLease.ServiceTicket(t.Context(), "ldap/second.example.test"); err != nil {
			t.Fatal("nonfatal write-back failure discarded the acquired ticket", err)
		}
	}
	if len(outcomes) != 2 || outcomes[0] != observe.Success || outcomes[1] == observe.Success ||
		peer.requests.Load() != before+2 || !bytes.Equal(written, readCacheTestFile(t, path)) {
		t.Fatal("unexpected write-back outcome or ticket request count", outcomes)
	}
}

func TestFILERecordLocks(t *testing.T) {
	path := filepath.Join(privateCacheTestDir(t), "cache")
	owner, _ := passwordFixture(t)
	lease := acquireCacheTestLease(t, owner)
	if err := lease.SaveTGT(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	dir, err := openCCacheParent(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(dir) }()
	for _, writer := range []bool{false, true} {
		t.Run(fmt.Sprint("writer=", writer), func(t *testing.T) {
			_, closeFile, err := openLockedCCache(t.Context(), dir, filepath.Base(path), writer)
			if err != nil {
				t.Fatal(err)
			}
			defer closeFile()
			runFILELockChild(t, path, true, true)
			runFILELockChild(t, path, false, writer)
			var wait sync.WaitGroup
			for range 8 {
				wait.Go(func() {
					ctx, cancel := context.WithTimeout(t.Context(), 15*time.Millisecond)
					defer cancel()
					if _, closeOther, err := openLockedCCache(ctx, dir, filepath.Base(path), true); !errors.Is(err, context.DeadlineExceeded) {
						if closeOther != nil {
							closeOther()
						}
						t.Errorf("same-inode lock wait: %v", err)
					}
				})
			}
			wait.Wait()
			runFILELockChild(t, path, true, true)
		})
	}
	runFILELockChild(t, path, true, false)
}

func runFILELockChild(t *testing.T, path string, write, blocked bool) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestFILELockChild$") // #nosec G204 G702 -- Run this test binary.
	cmd.Env = append(os.Environ(), "ADBIND_LOCK_TEST_PATH="+path, fmt.Sprint("ADBIND_LOCK_TEST_WRITE=", write),
		fmt.Sprint("ADBIND_LOCK_TEST_BLOCKED=", blocked))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("record lock child: %v: %s", err, out)
	}
}

func TestFILELockChild(t *testing.T) {
	path := os.Getenv("ADBIND_LOCK_TEST_PATH")
	if path == "" {
		t.Skip("helper only")
	}
	dir, err := openCCacheParent(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(dir) }()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, closeFile, err := openLockedCCache(ctx, dir, filepath.Base(path), os.Getenv("ADBIND_LOCK_TEST_WRITE") == "true")
	if closeFile != nil {
		defer closeFile()
	}
	if os.Getenv("ADBIND_LOCK_TEST_BLOCKED") == "true" {
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("expected an inter-process lock timeout", err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
}

func TestFILEInPlaceTGTMergePreservesInode(t *testing.T) {
	owner, _ := passwordFixture(t)
	lease := acquireCacheTestLease(t, owner)
	initial := initialCacheForUpdate(t, lease)
	path := filepath.Join(privateCacheTestDir(t), "cache")
	writeExternal(t, path, cacheWithUnrelatedRecords(t, initial.Credentials[0]))
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if result, saveErr := lease.SaveTGTInPlace(t.Context(), path, CCacheCreateOrMerge); saveErr != nil || result != CCacheUpdated {
		t.Fatal(result, saveErr)
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("in-place update changed the inode", err)
	}
	updated := decodeUpdateFixture(t, readCacheTestFile(t, path))
	if len(updated.Credentials) != 4 {
		t.Fatal("in-place update did not preserve unrelated records")
	}
}

func TestFILEConcurrentProcessAppends(t *testing.T) {
	owner, _ := passwordFixture(t)
	owner.options.CCacheWriteBack = true
	lease := acquireCacheTestLease(t, owner)
	dir := privateCacheTestDir(t)
	source, dest := filepath.Join(dir, "source"), filepath.Join(dir, "destination")
	for _, path := range []string{source, dest} {
		if err := lease.SaveTGT(t.Context(), path); err != nil {
			t.Fatal(err)
		}
	}
	// Reassociate the lease with the source without changing the saved TGT.
	if _, err := lease.SaveTGTWithPolicy(t.Context(), source, CCacheCreateOrMerge); err != nil {
		t.Fatal(err)
	}
	for _, service := range []string{"ldap/one.example.test", "ldap/two.example.test"} {
		if _, err := lease.ServiceTicket(t.Context(), service); err != nil {
			t.Fatal(err)
		}
	}
	initial := readCacheTestFile(t, dest)
	var wait sync.WaitGroup
	for _, index := range []string{"1", "2", "1", "2"} {
		wait.Go(func() {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestFILEAppendChild$") // #nosec G204 G702 -- Run this test binary.
			cmd.Env = append(os.Environ(), "ADBIND_APPEND_SOURCE="+source, "ADBIND_APPEND_DEST="+dest, "ADBIND_APPEND_INDEX="+index)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("append child: %v: %s", err, out)
			}
		})
	}
	wait.Wait()
	body := readCacheTestFile(t, dest)
	if !bytes.HasPrefix(body, initial) || len(decodeUpdateFixture(t, body).Credentials) != 3 {
		t.Fatal("concurrent processes lost or duplicated a record")
	}
}

func TestFILEAppendChild(t *testing.T) {
	source := os.Getenv("ADBIND_APPEND_SOURCE")
	if source == "" {
		t.Skip("helper only")
	}
	body, err := readFileCCache(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	cache := decodeUpdateFixture(t, body)
	index := 1
	if os.Getenv("ADBIND_APPEND_INDEX") == "2" {
		index = 2
	}
	cache.Credentials = cache.Credentials[index : index+1]
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := appendFileTicket(ctx, os.Getenv("ADBIND_APPEND_DEST"), cache, func(f func() error) error { return f() }); err != nil {
		t.Fatal(err)
	}
}

func TestFILECacheForeignOwner(t *testing.T) {
	dir := privateCacheTestDir(t)
	path := filepath.Join(dir, "cache")
	if err := os.WriteFile(path, []byte{5, 4}, 0o600); err != nil {
		t.Fatal(err)
	}
	var stamp unix.Stat_t
	if err := unix.Lstat(path, &stamp); err != nil {
		t.Fatal(err)
	}
	if !privateCCacheFile(stamp) {
		t.Fatal("private cache fixture unexpectedly refused")
	}
	// Exercise the same metadata check without requiring chown privileges.
	stamp.Uid ^= 1
	if privateCCacheFile(stamp) {
		t.Fatal("foreign-owned cache metadata accepted")
	}
	if os.Geteuid() != 0 {
		return
	}
	if err := os.Chown(path, 1, -1); err != nil {
		t.Skip("cannot chown fixture in this environment")
	}
	if _, err := readFileCCache(t.Context(), path); !errors.Is(err, ErrCCacheUnsafe) {
		t.Fatal("foreign-owned cache read was not refused", err)
	}
}

func TestFILEAppendDeduplicatesAndRefusesUnsafeCaches(t *testing.T) {
	owner, _ := passwordFixture(t)
	owner.options.CCacheWriteBack = true
	lease := acquireCacheTestLease(t, owner)
	dir := privateCacheTestDir(t)
	path := filepath.Join(dir, "cache")
	if err := lease.SaveTGT(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	if _, err := lease.ServiceTicket(t.Context(), "ldap/dc.example.test"); err != nil {
		t.Fatal(err)
	}
	original := readCacheTestFile(t, path)
	export := decodeUpdateFixture(t, original)
	if len(export.Credentials) != 2 {
		t.Fatal("expected appended service ticket")
	}
	export.Credentials = export.Credentials[1:]
	commit := func(f func() error) error { return f() }
	if err := appendFileTicket(t.Context(), path, export, commit); err != nil ||
		!bytes.Equal(original, readCacheTestFile(t, path)) {
		t.Fatal("duplicate append changed bytes", err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(path, alias); err != nil {
		t.Fatal(err)
	}
	if err := appendFileTicket(t.Context(), alias, export, commit); !errors.Is(err, ErrCCacheUnsafe) {
		t.Fatal("symlink accepted", err)
	}
	if err := os.Chmod(path, 0o644); err != nil { // #nosec G302 -- Deliberately unsafe fixture.
		t.Fatal(err)
	}
	if err := appendFileTicket(t.Context(), path, export, commit); !errors.Is(err, ErrCCacheUnsafe) {
		t.Fatal("unsafe permissions accepted", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	mismatch := *export
	mismatch.DefaultPrincipal = credentials.Principal{Realm: "OTHER.TEST", PrincipalName: export.DefaultPrincipal.PrincipalName}
	if err := appendFileTicket(t.Context(), path, &mismatch, commit); !errors.Is(err, ErrCCachePrincipalMismatch) ||
		!bytes.Equal(original, readCacheTestFile(t, path)) {
		t.Fatal("principal mismatch was not refused without mutation", err)
	}
}
