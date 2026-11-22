package windowsjoin

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func TestNativeIncompleteDedicatedStatus(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires elevated native token; temporary local fixtures only")
	}
	for _, stage := range []Stage{Planned, Creating, RecoveryRequired} {
		t.Run(string(stage), func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "private")
			o := testOptions()
			o.Keytab, o.OwnershipRecord = filepath.Join(root, "machine.keytab"), filepath.Join(root, "ownership.json")
			s, err := openDiskStore(o, true)
			if err != nil {
				t.Fatal(err)
			}
			p, err := BuildPlan(o, "HOST")
			if err != nil {
				closeProvisioningFixture(t, s)
				t.Fatal(err)
			}
			f, _ := newFixture(t)
			r := Record{
				SchemaVersion: 1, OperationID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				Stage: stage, Plan: p, Host: f.host, Generation: 1, NewObject: true,
			}
			if beginErr := s.Begin(t.Context(), r); beginErr != nil {
				closeProvisioningFixture(t, s)
				t.Fatal(beginErr)
			}
			if closeStoreErr := s.Close(); closeStoreErr != nil {
				t.Fatal(closeStoreErr)
			}
			view, err := InspectWindows(t.Context(), StatusOptions{OwnershipRecord: o.OwnershipRecord, OperationID: r.OperationID})
			if stage == Planned {
				if err != nil || view.Status != "local_evidence" {
					t.Fatal("pre-write journal unavailable", view, err)
				}
			} else if !errors.Is(err, ErrRecoveryRequired) || view.Status != "recovery_required" {
				t.Fatal("ambiguous creation journal was not inspectable", view, err)
			}
			if view.Object != (Identity{}) || view.KeytabState != "not_checked" ||
				view.CandidateState != "not_staged" || view.RemoteState != "not_checked" {
				t.Fatal("unconfirmed account was fabricated or secrets assumed", view)
			}
			if _, err := os.Stat(o.OwnershipRecord); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("inspection created missing ownership", err)
			}
		})
	}
}

func TestNativeStatusRefusesUnsafeOrMissingLock(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires elevated native token; temporary local fixtures only")
	}
	root := filepath.Join(t.TempDir(), "private")
	dir, _, err := windowsplatform.OpenAdminDirectory(root, true)
	if err != nil {
		t.Fatal(err)
	}
	opts := StatusOptions{OwnershipRecord: filepath.Join(root, "ownership.json")}
	if _, inspectErr := InspectWindows(t.Context(), opts); inspectErr == nil {
		closeProvisioningFixture(t, dir)
		t.Fatal("inspection invented an absent lifecycle lock")
	}
	if _, statLockErr := os.Stat(filepath.Join(root, "w20-lock")); !errors.Is(statLockErr, os.ErrNotExist) {
		closeProvisioningFixture(t, dir)
		t.Fatal("inspection created a lifecycle lock", statLockErr)
	}
	file, err := dir.OpenFile("w20-lock", true, false)
	if err != nil {
		closeProvisioningFixture(t, dir)
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		closeProvisioningFixture(t, dir)
		t.Fatal(err)
	}
	if err := dir.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(root, "w20-lock"), filepath.Join(root, "lock-alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectWindows(t.Context(), opts); err == nil {
		t.Fatal("hardlinked lifecycle lock accepted")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := InspectWindows(cancelled, opts); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled inspection attempted local access", err)
	}
	for _, path := range []string{
		`\\server\share\ownership.json`, `C:\Private\ownership.json:stream`,
		filepath.Join(root, "w20-reserved.json"),
	} {
		if _, err := InspectWindows(t.Context(), StatusOptions{OwnershipRecord: path}); err == nil {
			t.Fatal("unsafe inspection path accepted", path)
		}
	}
}
