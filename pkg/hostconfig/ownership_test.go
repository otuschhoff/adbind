//go:build !windows

package hostconfig

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func closeOwnershipFixture(t *testing.T, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil {
		t.Error(err)
	}
}

func ownershipFixtureRoot(t *testing.T) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeOwnershipFixture(t, root) })
	return root
}

func TestOwnershipRollbackRecoveryAndConflict(t *testing.T) {
	root := ownershipFixtureRoot(t)
	dir := filepath.Join(root.Name(), "owner")
	path := filepath.Join(root.Name(), "resolv.conf")
	include := filepath.Join(root.Name(), "adbind.conf")
	original := []byte("# administrator\n nameserver 192.0.2.53\n")
	if err := root.WriteFile("resolv.conf", original, 0o640); err != nil {
		t.Fatal(err)
	}
	manager, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second, openErr := Open(dir); openErr == nil {
		closeOwnershipFixture(t, second)
		t.Fatal("second process acquired host ownership")
	}
	plan := []Change{{Path: path, Content: []byte("generation one"), Mode: 0o644}, {Path: include, Content: []byte("owned include"), Mode: 0o644, Exclusive: true}}
	if applyErr := manager.Apply(plan); applyErr != nil {
		t.Fatal(applyErr)
	}
	info, err := root.Stat("resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatal("administrator permissions changed")
	}
	failed := false
	manager.publish = func(path string, content []byte, mode os.FileMode, uid, gid int) error {
		if path == include && !failed {
			failed = true
			return errors.New("injected write failure")
		}
		return atomicWrite(path, content, mode, uid, gid)
	}
	plan[0].Content, plan[1].Content = []byte("generation two"), []byte("include two")
	if rollbackErr := manager.Apply(plan); rollbackErr == nil {
		t.Fatal("write failure was hidden")
	}
	body, err := root.ReadFile("resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "generation one" {
		t.Fatal("failed transaction did not retain previous generation")
	}
	if closeErr := manager.lock.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	manager.closed = true
	restarted, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeOwnershipFixture(t, restarted)
	body, err = root.ReadFile("resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != string(original) {
		t.Fatal("restart did not restore exact administrator baseline")
	}
	if _, statErr := root.Stat("adbind.conf"); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("restart retained stale owned include")
	}
	if applyErr := restarted.Apply(plan); applyErr != nil {
		t.Fatal(applyErr)
	}
	if writeErr := root.WriteFile("resolv.conf", []byte("external editor"), 0o640); writeErr != nil {
		t.Fatal(writeErr)
	}
	if closeErr := restarted.Close(); !errors.Is(closeErr, ErrConflict) {
		t.Fatalf("external edit not reported: %v", closeErr)
	}
	body, err = root.ReadFile("resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "external editor" {
		t.Fatal("external edit overwritten")
	}
}

func TestOwnershipRefusesSymlinksUnownedIncludesAndCorruptJournal(t *testing.T) {
	root := ownershipFixtureRoot(t)
	path := filepath.Join(root.Name(), "host.conf")
	if err := root.WriteFile("host.conf", []byte("administrator"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root.Name(), "link.conf")
	if err := root.Symlink(path, "link.conf"); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root.Name(), "owner")
	manager, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []Change{{Path: link, Content: []byte("owned"), Mode: 0o644}, {Path: path, Content: []byte("owned"), Mode: 0o644, Exclusive: true}, {Path: path, Content: []byte("owned"), Mode: 0o666}} {
		if err := manager.Apply([]Change{change}); err == nil {
			t.Fatalf("unsafe plan accepted: %s", change.Path)
		}
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(filepath.Join("owner", "journal.json"), []byte(`{"Version":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if manager, err := Open(dir); err == nil {
		closeOwnershipFixture(t, manager)
		t.Fatal("corrupt journal accepted")
	}
}

func TestOwnershipRecoversPendingCrash(t *testing.T) {
	root := ownershipFixtureRoot(t)
	path := filepath.Join(root.Name(), "host.conf")
	if err := root.WriteFile("host.conf", []byte("administrator"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root.Name(), "owner")
	manager, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	manager.state.Records = []record{{Path: path, Original: []byte("administrator"), Exists: true, Mode: 0o644, UID: os.Geteuid(), GID: os.Getegid(), Pending: []byte("pending generation"), PendingExists: true}}
	if saveErr := manager.save(); saveErr != nil {
		t.Fatal(saveErr)
	}
	if writeErr := atomicWrite(path, []byte("pending generation"), 0o644, os.Geteuid(), os.Getegid()); writeErr != nil {
		t.Fatal(writeErr)
	}
	if closeErr := manager.lock.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	manager.closed = true
	restarted, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeOwnershipFixture(t, restarted)
	body, err := root.ReadFile("host.conf")
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "administrator" {
		t.Fatal("crash between publish and commit was not recovered")
	}
}

func TestDryRunRenderReadinessBootstrapAndOwnedIncludes(t *testing.T) {
	policy := Policy{Resolver: true, Kerberos: true, SSH: true}
	input := RenderInput{Domain: "example.test", TrustedDomains: []string{"trusted.test"}, ResolverBaseline: []byte("# administrator\nnameserver 192.0.2.53\noptions timeout:1\n"), DNSReady: true, KerberosReady: true}
	plan, err := Render(policy, input)
	if err != nil || len(plan) != 4 {
		t.Fatalf("plan=%v error=%v", plan, err)
	}
	if plan[0].Exclusive || !plan[1].Exclusive || !plan[2].Exclusive || !plan[3].Exclusive {
		t.Fatal("incorrect file ownership policy")
	}
	input.DNSReady = false
	if _, err := Render(policy, input); err == nil {
		t.Fatal("partial resolver readiness accepted")
	}
	input.DNSReady, input.KerberosReady = true, false
	if _, err := Render(policy, input); err == nil {
		t.Fatal("partial Kerberos readiness accepted")
	}
	input.KerberosReady = true
	input.ResolverBaseline = []byte("nameserver 127.0.0.53\n")
	if _, err := Render(policy, input); err == nil {
		t.Fatal("bootstrap loop accepted")
	}
	input.ResolverBaseline = []byte("nameserver 192.0.2.53\n")
	input.TrustedDomains = []string{"evil\n[realms]"}
	if _, err := Render(policy, input); err == nil {
		t.Fatal("realm injection accepted")
	}
	if plan, err := Render(Policy{}, RenderInput{}); err != nil || len(plan) != 0 {
		t.Fatal("disabled host policy produced changes")
	}
}

func TestValidationFailureRestoresAllPriorFiles(t *testing.T) {
	root := ownershipFixtureRoot(t)
	owner, err := Open(filepath.Join(root.Name(), "owner"))
	if err != nil {
		t.Fatal(err)
	}
	defer closeOwnershipFixture(t, owner)
	path := filepath.Join(root.Name(), "owned.conf")
	if applyErr := owner.Apply([]Change{{Path: path, Content: []byte("generation one"), Mode: 0o644, Exclusive: true}}); applyErr != nil {
		t.Fatal(applyErr)
	}
	if validationErr := owner.ApplyValidated([]Change{{Path: path, Content: []byte("generation two"), Mode: 0o644, Exclusive: true}}, func() error { return errors.New("injected service validation failure") }); validationErr == nil {
		t.Fatal("service validation failure hidden")
	}
	body, err := root.ReadFile("owned.conf")
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "generation one" {
		t.Fatal("invalid service configuration was not rolled back")
	}
	baseline, err := owner.Baseline(path)
	if err != nil || len(baseline) != 0 {
		t.Fatal("new owned include acquired administrator content", err)
	}
}

func TestSSHIncludeRejectsConditionalActivation(t *testing.T) {
	root := ownershipFixtureRoot(t)
	parent := filepath.Join(root.Name(), "ssh_config")
	include := filepath.Join(root.Name(), "adbind.conf")
	for _, scope := range []string{"Host *", "Match all"} {
		if err := root.WriteFile("ssh_config", []byte(scope+"\nInclude "+include+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := validateInclude(parent, include, true); err == nil {
			t.Fatalf("accepted conditional include under %s", scope)
		}
	}
}

func TestIncludeActivationRequiresAdministratorDeclaration(t *testing.T) {
	root := ownershipFixtureRoot(t)
	parent := filepath.Join(root.Name(), "parent.conf")
	include := filepath.Join(root.Name(), "adbind.conf")
	if err := root.WriteFile("parent.conf", []byte("# include "+include+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateInclude(parent, include, false); err == nil {
		t.Fatal("inactive include advertised as managed")
	}
	if err := root.WriteFile("parent.conf", []byte("includedir "+root.Name()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateInclude(parent, include, false); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("parent.conf", []byte("Include "+filepath.Join(root.Name(), "*.conf")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateInclude(parent, include, true); err != nil {
		t.Fatal(err)
	}
}

func TestHostUpdatesAvoidNoopWritesAndPreserveExternalBaselineEdits(t *testing.T) {
	root := ownershipFixtureRoot(t)
	path := filepath.Join(root.Name(), "host.conf")
	if err := root.WriteFile("host.conf", []byte("administrator"), 0o644); err != nil {
		t.Fatal(err)
	}
	owner, err := Open(filepath.Join(root.Name(), "owner"))
	if err != nil {
		t.Fatal(err)
	}
	defer closeOwnershipFixture(t, owner)
	plan := []Change{{Path: path, Content: []byte("managed"), Mode: 0o600}}
	if applyErr := owner.Apply(plan); applyErr != nil {
		t.Fatal(applyErr)
	}
	owner.publish = func(string, []byte, os.FileMode, int, int) error { return errors.New("unexpected no-op write") }
	if applyErr := owner.ApplyValidated(plan, func() error { return errors.New("unexpected no-op service reload") }); applyErr != nil {
		t.Fatal(applyErr)
	}
	owner.publish = atomicWrite
	if writeErr := root.WriteFile("host.conf", []byte("administrator"), 0o644); writeErr != nil {
		t.Fatal(writeErr)
	}
	if applyErr := owner.Apply(plan); !errors.Is(applyErr, ErrConflict) {
		t.Fatal("external baseline edit not treated as ownership conflict", applyErr)
	}
	body, err := root.ReadFile("host.conf")
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "administrator" {
		t.Fatal("external baseline edit overwritten during rollback")
	}
}
