package kerberos

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/kerberos/keytab"
)

func TestCredentialMethodOrderFallbackAndPinning(t *testing.T) {
	options, peer, snapshot := externalFixture(t)
	writeExternal(t, options.CCache, snapshot)
	options.Keytab = filepath.Join(t.TempDir(), "missing.keytab")
	methods := []Source{SourceKeytab, SourceCCache}
	options.SourceMethods = methods
	owner := sourceOwner(t, options)
	methods[0], methods[1] = SourceSSPI, SourceSSPI
	before := peer.requests.Load()
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	lease.Release()
	status := owner.SourceStatus()
	if !status.Pinned || status.Identity.Source != SourceCCache || len(status.Attempts) != 2 ||
		status.Attempts[0].Source != SourceKeytab || status.Attempts[0].Cause == nil || status.Attempts[1].Cause != nil {
		t.Fatal("ordered fallback or diagnostics lost", status)
	}
	status.Attempts[0].Source = SourceSSPI
	status.Attempts[1].Principals[0].Method = PrincipalSelectorMethod
	if got := owner.SourceStatus(); got.Attempts[0].Source != SourceKeytab || got.Attempts[1].Principals[0].Method != PrincipalSource {
		t.Fatal("diagnostics alias owner state", got)
	}
	if err := os.Remove(options.CCache); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KRB5CCNAME", "FILE:"+filepath.Join(t.TempDir(), "different.ccache"))
	if lease, err := owner.Acquire(t.Context()); err == nil {
		lease.Release()
		t.Fatal("failed pinned source switched or reused stale credentials")
	}
	if owner.SourceStatus().Identity != status.Identity || peer.requests.Load() != before {
		t.Fatal("pinned identity changed or FILE cache performed AS work")
	}
}

func TestExpiredPreferredCacheFallsBackToKeytab(t *testing.T) {
	options, peer, snapshot := externalFixture(t)
	for _, entry := range snapshot.GetEntries() {
		entry.EndTime = time.Now().Add(-time.Minute)
	}
	writeExternal(t, options.CCache, snapshot)
	_, path := fixtureOwner(t, nil, peer)
	options.Keytab = path
	options.SourceMethods = []Source{SourceCCache, SourceKeytab}
	owner := sourceOwner(t, options)
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	status := owner.SourceStatus()
	if status.Identity.Source != SourceKeytab || len(status.Attempts) != 2 || !errors.Is(status.Attempts[0].Cause, ErrExpired) {
		t.Fatal("expired credential fallback was not observable", status)
	}
}

func TestCredentialAllowlistsDisableOmittedMethods(t *testing.T) {
	options, peer, snapshot := externalFixture(t)
	writeExternal(t, options.CCache, snapshot)
	for _, methods := range [][]Source{{}, {SourceKeytab}} {
		selected := options
		selected.SourceMethods = methods
		owner := sourceOwner(t, selected)
		before := peer.requests.Load()
		if lease, err := owner.Acquire(t.Context()); !errors.Is(err, ErrUnavailable) {
			if lease != nil {
				lease.Release()
			}
			t.Fatal("disabled cache or discovery accepted", methods, err)
		}
		if owner.SourceStatus().Pinned || peer.requests.Load() != before {
			t.Fatal("disabled method did work")
		}
	}
	selected := options
	selected.Source = SourceKeytab
	selected.SourceMethods = []Source{SourceCCache}
	owner := sourceOwner(t, selected)
	if _, err := owner.Acquire(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("Source bypassed allowlist", err)
	}
}

func TestPrincipalOrderConstraintsAndPinnedSelector(t *testing.T) {
	for _, test := range []struct {
		methods   []PrincipalMethod
		wantCalls int
	}{
		{[]PrincipalMethod{PrincipalSource, PrincipalSelectorMethod}, 0},
		{[]PrincipalMethod{PrincipalSelectorMethod, PrincipalSource}, 2},
	} {
		t.Run(string(test.methods[0]), func(t *testing.T) {
			calls := 0
			owner, _ := fixtureOwner(t, func(options *Options) {
				options.SourceMethods = []Source{SourceKeytab}
				options.PrincipalMethods = test.methods
				options.PrincipalSelector = func(context.Context, []keytab.EntryMetadata) (string, error) {
					calls++
					return "OTHER@EXAMPLE.TEST", nil
				}
			}, &fixture{})
			test.methods[0] = PrincipalExplicit
			lease, err := owner.Acquire(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			lease.Release()
			if calls != test.wantCalls {
				t.Fatal("principal preference or copied list lost", calls, test.wantCalls)
			}
			initialCalls := calls
			lease, err = owner.Acquire(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			lease.Release()
			if calls != initialCalls {
				t.Fatal("pinned identity reran discovery")
			}
			status := owner.SourceStatus()
			if status.Identity.Principal != "MACHINE$@EXAMPLE.TEST" {
				t.Fatal("explicit principal constraint bypassed", status)
			}
			if test.wantCalls != 0 && (len(status.Attempts[0].Principals) != 2 || status.Attempts[0].Principals[0].Cause == nil) {
				t.Fatal("failed principal method hidden after fallback", status)
			}
		})
	}
}

func TestPrincipalDiscoveryCanBeDisabled(t *testing.T) {
	for _, methods := range [][]PrincipalMethod{{}, {PrincipalSelectorMethod}, {PrincipalExplicit}} {
		owner, _ := fixtureOwner(t, func(options *Options) {
			options.Principal = ""
			options.SourceMethods = []Source{SourceKeytab}
			options.PrincipalMethods = methods
		}, &fixture{})
		if lease, err := owner.Acquire(t.Context()); !errors.Is(err, ErrUnavailable) {
			if lease != nil {
				lease.Release()
			}
			t.Fatal("disabled or unavailable principal method accepted", methods, err)
		}
	}
}

func TestFallbackDoesNotBypassPendingNativeCleanup(t *testing.T) {
	options, _, snapshot := externalFixture(t)
	writeExternal(t, options.CCache, snapshot)
	options.SourceMethods = []Source{SourceKeytab, SourceCCache}
	options.MaxClients = 1
	owner := sourceOwner(t, options)
	ref, err := owner.reserveNative(false)
	if err != nil {
		t.Fatal(err)
	}
	cause := errors.New("synthetic native cleanup failure")
	ref.cleanup = func() error { return cause }
	ref.release(cause)
	defer ref.release(nil)
	lease, err := owner.Acquire(t.Context())
	if err == nil {
		lease.Release()
		t.Fatal("file fallback bypassed retained native credential admission")
	}
	if status := owner.SourceStatus(); status.Pinned || len(status.Attempts) != 1 {
		t.Fatal("discovery continued with pending cleanup", status)
	}
}

func TestInvalidDiscoveryMethodsFailConstruction(t *testing.T) {
	for _, options := range []Options{
		{SourceMethods: []Source{SourceAuto}},
		{SourceMethods: []Source{"unknown"}},
		{SourceMethods: []Source{SourceCCache, SourceCCache}},
		{PrincipalMethods: []PrincipalMethod{"unknown"}},
		{PrincipalMethods: []PrincipalMethod{PrincipalSource, PrincipalSource}},
	} {
		if owner, err := New(options); err == nil {
			_ = owner.Close(t.Context())
			t.Fatal("invalid allowlist accepted", options)
		}
	}

}
