//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/internal/ldaptest"
)

func TestLinuxShippedCredentialCache(t *testing.T) {
	t.Parallel()
	binary := buildLinuxDaemon(t)
	t.Run("authority-upgrade-restart", func(t *testing.T) {
		peer := &linuxCachePeer{}
		policy := "{auth: {caller_rate_per_second: 1000, account_rate_per_second: 1000, password_cache: {enabled: true}}}"
		f := startLinuxDirectoryFixture(t, binary, policy, "", peer.reply, "--acknowledge-password-cache-risk")
		first := f.dial(t)
		f.startTLS(t, first)
		if err := first.Bind("alice@example.test", "fixture-valid"); err != nil {
			t.Fatal(err)
		}
		query := cacheExecutableQuery("cn=CacheCredential,dc=example,dc=test", "(objectClass=*)", "cn")
		original, err := first.Search(query)
		if err != nil || len(original.Entries) != 1 {
			t.Fatal("protected user cache fill", err)
		}
		fresh := f.dial(t)
		f.startTLS(t, fresh)
		if err := fresh.Bind("alice@example.test", "fixture-valid"); err != nil {
			t.Fatal("fresh same-identity verifier Bind", err)
		}
		repeated, err := fresh.Search(query)
		if err != nil || len(repeated.Entries) != 1 || repeated.Entries[0].GetAttributeValue("cn") != original.Entries[0].GetAttributeValue("cn") {
			t.Fatal("fresh credential authority did not reuse its same-identity query", err)
		}
		stats := f.snapshot(t).LDAP
		if f.upstream.UserBinds.Load() != 1 || stats.Credentials.Live != 1 || stats.Credentials.Fresh != 1 ||
			stats.Credentials.Entries != 1 || stats.Credentials.Upgrades != 0 || peer.calls(query.BaseDN) != 1 {
			t.Fatal("cached Bind submitted a password or claimed an upstream session", stats)
		}
		miss := cacheExecutableQuery("cn=CacheUpgrade,dc=example,dc=test", "(objectClass=*)", "cn")
		upgraded, err := fresh.Search(miss)
		if err != nil || len(upgraded.Entries) != 1 || upgraded.Entries[0].GetAttributeValue("cn") != original.Entries[0].GetAttributeValue("cn") {
			t.Fatal("recoverable password did not create protected user-only session", err)
		}
		if f.upstream.UserBinds.Load() != 2 || f.snapshot(t).LDAP.Credentials.Upgrades != 1 {
			t.Fatal("cache miss did not perform exactly one bounded user session upgrade", f.snapshot(t).LDAP)
		}
		before := f.upstream.UserBinds.Load()
		if err := fresh.Bind("alice@example.test", "fixture-wrong"); !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			t.Fatal("wrong password became a cached success", err)
		}
		if f.upstream.UserBinds.Load() != before+1 {
			t.Fatal("mismatched verifier did not require one protected live submission")
		}
		if _, err := fresh.Search(query); !ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
			t.Fatal("failed cached rebind retained rights", err)
		}
		f.process.stop(t, syscall.SIGTERM)
		if err := filepath.WalkDir(f.state, func(path string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			body, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			defer clear(body)
			if bytes.Contains(body, []byte("fixture-valid")) || bytes.Contains(body, []byte("fixture-wrong")) {
				t.Error("credential plaintext persisted in instance state", filepath.Base(path))
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		f.process = launchLinuxProcess(t, binary, []string{"--config", f.path, "--state-directory", f.state,
			"--observe-addr", f.observe, "--no-ldap-auto-refresh", "--acknowledge-password-cache-risk"}, nil, "")
		waitLinux(t, func() bool { return f.ready(t) }, "same-state restarted directory and listener")
		if s := f.snapshot(t).LDAP; s.Credentials.Entries != 0 || s.Cache.Storage.Entries != 0 {
			t.Fatal("restart restored verifier or user query state", s)
		}
		restarted := f.dial(t)
		f.startTLS(t, restarted)
		before = f.upstream.UserBinds.Load()
		if err := restarted.Bind("alice@example.test", "fixture-valid"); err != nil {
			t.Fatal(err)
		}
		if f.upstream.UserBinds.Load() != before+1 || f.snapshot(t).LDAP.Credentials.Live != 1 {
			t.Fatal("restart reused a prior process verifier")
		}
		f.replace(t, "password_cache: {enabled: true}", "password_cache: {enabled: false}")
		if f.snapshot(t).LDAP.Credentials.Entries != 0 {
			t.Fatal("disable replacement retained credential records")
		}
		f.process.stop(t, syscall.SIGTERM)
		waitLinux(t, func() bool { return f.upstream.Active.Load() == 0 }, "retired/restarted credential-owner drain")
	})
	t.Run("fixed-short-fresh-age", func(t *testing.T) {
		policy := "{auth: {caller_rate_per_second: 1000, account_rate_per_second: 1000, password_cache: {enabled: true, fresh_ttl: 300ms, absolute_ttl: 1s, verifier_ttl: 2s}}}"
		f := startLinuxDirectoryFixture(t, binary, policy, "", protectedFixtureResponse, "--acknowledge-password-cache-risk")
		// Initial metadata scans can invalidate credentials after LDAP becomes ready.
		waitLinux(t, func() bool {
			body, err := os.ReadFile(f.process.output)
			if err != nil {
				t.Fatal(err)
			}
			output := string(body)
			return strings.Contains(output, "Initial trust domain scan completed (domain=example.test)") &&
				strings.Contains(output, "Initial DC lookup scan completed (domain=example.test)") &&
				strings.Contains(output, "Initial domain info scan completed (domain=example.test)")
		}, "initial metadata scans before measuring fixed credential age")
		client := f.dial(t)
		f.startTLS(t, client)
		firstStarted := time.Now()
		if err := client.Bind("alice@example.test", "fixture-valid"); err != nil {
			t.Fatal(err)
		}
		firstCompleted := time.Now()
		time.Sleep(150 * time.Millisecond)
		if err := client.Bind("alice@example.test", "fixture-valid"); err != nil {
			t.Fatal(err)
		}
		if f.upstream.UserBinds.Load() != 1 {
			t.Fatal("fresh confirmation did not use its verifier", "since-first-start", time.Since(firstStarted),
				"since-first-reply", time.Since(firstCompleted), "credentials", f.snapshot(t).LDAP.Credentials)
		}
		time.Sleep(200 * time.Millisecond)
		if err := client.Bind("alice@example.test", "fixture-valid"); err != nil {
			t.Fatal(err)
		}
		if f.upstream.UserBinds.Load() != 2 {
			t.Fatal("fresh hit renewed age or expired age did not require live Bind")
		}
		f.process.stop(t, syscall.SIGTERM)
	})
	t.Run("failed-upgrade-no-machine-rights", func(t *testing.T) {
		peer := &linuxCachePeer{}
		var reject atomic.Bool
		f := startLinuxDirectoryFixture(t, binary,
			"{auth: {caller_rate_per_second: 1000, account_rate_per_second: 1000, password_cache: {enabled: true}}}",
			"", func(request *ber.Packet, identity string) []byte {
				if request.Children[1].Tag == ldap.ApplicationBindRequest && reject.Load() {
					return ldaptest.ResultWithDiagnostic(request, ldap.ApplicationBindResponse, 49, "AcceptSecurityContext error, data 775, v2580")
				}
				return peer.reply(request, identity)
			}, "--acknowledge-password-cache-risk")
		first := f.dial(t)
		f.startTLS(t, first)
		if err := first.Bind("alice@example.test", "fixture-valid"); err != nil {
			t.Fatal(err)
		}
		cached := f.dial(t)
		f.startTLS(t, cached)
		if err := cached.Bind("alice@example.test", "fixture-valid"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
		reject.Store(true)
		query := cacheExecutableQuery("cn=CacheUnauthorized,dc=example,dc=test", "(objectClass=*)", "cn")
		if _, err := cached.Search(query); !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			t.Fatal("failed session upgrade did not expose its explicit account verdict", err)
		}
		if f.upstream.UserBinds.Load() != 2 || peer.calls(query.BaseDN) != 0 || f.snapshot(t).LDAP.Credentials.Entries != 0 {
			t.Fatal("failed user upgrade borrowed machine reads or retained rejected authority", f.snapshot(t).LDAP)
		}
		f.process.stop(t, syscall.SIGTERM)
	})
}
