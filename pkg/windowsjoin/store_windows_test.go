package windowsjoin

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
	"golang.org/x/sys/windows"
)

func TestAdminPublicationNativePolicy(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("private administrator publication requires an elevated native Windows token")
	}
	root := filepath.Join(t.TempDir(), "private")
	o := testOptions()
	o.Keytab, o.OwnershipRecord = filepath.Join(root, "machine.keytab"), filepath.Join(root, "ownership.json")
	s, err := openDiskStore(o, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}()
	if second, err := openDiskStore(o, false); err == nil {
		second.Close()
		t.Fatal("concurrent local provisioning obtained the same directory")
	}
	f, _ := newFixture(t)
	p, err := BuildPlan(o, "WINDOWSHOST")
	if err != nil {
		t.Fatal(err)
	}
	l := Lifecycle{Remote: f, Store: s}
	r, err := l.Run(t.Context(), p, o)
	if err != nil || r.Status != "published" {
		t.Fatal("native private publication failed", r, err)
	}
	input, err := windowsplatform.OpenPrivateFile(o.Keytab, false)
	if err != nil {
		t.Fatal("native service-enable source compatibility failed", err)
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	encoded, err := s.read(s.keytab, 65536)
	if err != nil || validateCandidate(p, *f.object, encoded) != nil {
		t.Fatal("native candidate readback failed", err)
	}
	clear(encoded)
	owned, err := s.Ownership(t.Context())
	if err != nil || validateRecord(owned) != nil || owned.Stage != Published {
		t.Fatal("native durable ownership failed", err)
	}
	o.Rotate, o.AcknowledgeAccountChange = true, true
	o.AccountGUID, o.AccountSID = f.object.GUID, f.object.SID
	p, err = BuildPlan(o, "WINDOWSHOST")
	if err != nil {
		t.Fatal(err)
	}
	r, err = l.Run(t.Context(), p, o)
	if err != nil || r.KVNO != 2 {
		t.Fatal("native coordinated generation replacement failed", r, err)
	}
	backup, err := s.read("w20-"+r.OperationID+".previous-keytab", 65536)
	if err != nil {
		t.Fatal("native prior-input retention failed", err)
	}
	clear(backup)
	record, candidate, err := s.Load(t.Context(), r.OperationID)
	if err != nil || record.Stage != Published || validateCandidate(p, *f.object, candidate) != nil {
		t.Fatal("native journal/candidate reconciliation failed", err)
	}
	clear(candidate)
	o.Resume, o.Account, o.OU, o.Keytab = r.OperationID, "", "", ""
	o.Rotate, o.AcknowledgeAccountChange = false, false
	o.AccountGUID, o.AccountSID = "", ""
	p, err = BuildPlan(o, "WINDOWSHOST")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Resume(t.Context(), p, o.Resume); err != nil {
		t.Fatal("idempotent native published-state reconciliation failed", err)
	}
}

func TestNativePublicationRejectsHardlinkedArtifact(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires elevated native token")
	}
	root := filepath.Join(t.TempDir(), "private")
	o := testOptions()
	o.Keytab, o.OwnershipRecord = filepath.Join(root, "machine.keytab"), filepath.Join(root, "ownership.json")
	s, err := openDiskStore(o, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := s.write("original", []byte("bounded")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(root, "original"), filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.read("original", 16); err == nil {
		t.Fatal("hardlinked publication input was accepted")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Nanosecond)
	time.Sleep(time.Millisecond)
	defer cancel()
	if err := s.write("bounded", []byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(ctx, Record{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expired journal step was not rejected", err)
	}
}

func TestNativePartialPublicationRecovery(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires elevated native token")
	}
	o := testOptions()
	root := filepath.Join(t.TempDir(), "private")
	o.Keytab, o.OwnershipRecord = filepath.Join(root, "machine.keytab"), filepath.Join(root, "ownership.json")
	s, err := openDiskStore(o, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}()
	f, _ := newFixture(t)
	p, err := BuildPlan(o, "WINDOWSHOST")
	if err != nil {
		t.Fatal(err)
	}
	l := Lifecycle{Remote: f, Store: s}
	if _, err := l.Run(t.Context(), p, o); err != nil {
		t.Fatal(err)
	}
	previous, err := s.Ownership(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// A retained read handle prevents metadata replacement, after the new
	// keytab has been published, using genuine Windows sharing semantics.
	held, err := s.dir.OpenFile(s.ownership, false, false)
	if err != nil {
		t.Fatal(err)
	}
	o.Rotate, o.AcknowledgeAccountChange = true, true
	o.AccountGUID, o.AccountSID = f.object.GUID, f.object.SID
	p, err = BuildPlan(o, "WINDOWSHOST")
	if err != nil {
		held.Close()
		t.Fatal(err)
	}
	failed, runErr := l.Run(t.Context(), p, o)
	closeErr := held.Close()
	if !errors.Is(runErr, ErrRecoveryRequired) || closeErr != nil {
		t.Fatal("partial publication did not retain recovery", failed, runErr, closeErr)
	}
	current, err := s.Ownership(t.Context())
	if err != nil || current.OperationID != previous.OperationID {
		t.Fatal("old ownership was not retained at failed metadata replacement", err)
	}
	record, candidate, err := s.Load(t.Context(), failed.OperationID)
	defer clear(candidate)
	if err != nil || record.Stage != RecoveryRequired {
		t.Fatal("partial-publication journal/candidate missing", err)
	}
	published, err := s.read(s.keytab, 65536)
	defer clear(published)
	if err != nil || !bytes.Equal(published, candidate) {
		t.Fatal("test did not reach keytab-only publication", err)
	}
	f.authAdvance, f.object.USN = true, "102"
	o.Resume, o.Account, o.OU, o.Keytab = failed.OperationID, "", "", ""
	o.Rotate, o.AcknowledgeAccountChange = false, false
	o.AccountGUID, o.AccountSID = "", ""
	p, err = BuildPlan(o, "WINDOWSHOST")
	if err != nil {
		t.Fatal(err)
	}
	f.events = nil
	resumed, err := l.Resume(t.Context(), p, o.Resume)
	if err != nil || resumed.Status != "published" || resumed.KVNO != failed.KVNO {
		t.Fatal("partial publication with proven USN refresh failed recovery", resumed, err)
	}
	current, err = s.Ownership(t.Context())
	if err != nil || current.OperationID != failed.OperationID || current.Object.USN != "102" {
		t.Fatal("recovery did not reconcile refreshed ownership", err)
	}
	for _, event := range f.events {
		if event == "create" || event == "password" || event == "delete" || event == "derive" {
			t.Fatal("partial-publication resume mutated remote credentials", f.events)
		}
	}
	record.Stage = Publishing
	record.KeytabSHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := s.Publish(t.Context(), record, candidate, &current); err == nil {
		t.Fatal("substituted candidate hash accepted")
	}
}
