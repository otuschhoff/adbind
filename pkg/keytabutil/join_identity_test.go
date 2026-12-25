package keytabutil

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func testJoinIdentity() JoinIdentity {
	return JoinIdentity{
		Version: 1, Domain: "example.com", Principal: "ALT$@EXAMPLE.COM",
		ObjectDN: "CN=ALT,CN=Computers,DC=example,DC=com", ObjectSID: "S-1-5-21-5-7-6-1000",
		ObjectGUID: "04030201-0605-0807-090a-0b0c0d0e0f10", FQDN: "physical-host.example.com", KVNO: 263,
	}
}

func TestJoinIdentityValidationAndAbsentLegacy(t *testing.T) {
	good := testJoinIdentity()
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"version", "principal", "realm", "SID", "GUID", "DN", "KVNO", "FQDN"} {
		value := good
		switch field {
		case "version":
			value.Version = 2
		case "principal":
			value.Principal = "host/physical-host.example.com@EXAMPLE.COM"
		case "realm":
			value.Principal = "ALT$@OTHER.COM"
		case "SID":
			value.ObjectSID = "S-1-5-21-abc"
		case "GUID":
			value.ObjectGUID = "not-a-guid"
		case "DN":
			value.ObjectDN = "invalid"
		case "KVNO":
			value.KVNO = 0
		case "FQDN":
			value.FQDN = ""
		}
		if err := value.Validate(); err == nil {
			t.Fatal("invalid ownership metadata accepted", field)
		}
	}
	if identity, err := ReadJoinIdentity(filepath.Join(t.TempDir(), "legacy.keytab")); err != nil || identity != nil {
		t.Fatal("absent metadata changed legacy identity behavior", err)
	}
}

func TestJoinIdentityRootOwnershipAndBoundedDecoding(t *testing.T) {
	dir := openKeytabFixtureRoot(t)
	if err := dir.Chmod(".", 0o700); err != nil {
		t.Fatal(err)
	}
	const keytab = "machine.keytab"
	path := filepath.Join(dir.Name(), keytab)
	identityFile := JoinIdentityPath(keytab)
	body, err := json.Marshal(testJoinIdentity())
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.WriteFile(identityFile, body, 0o644); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if _, err := ReadJoinIdentity(path); err == nil {
			t.Fatal("runtime-owned file was accepted as root-controlled ownership")
		}
		return
	}
	if identity, err := ReadJoinIdentity(path); err != nil || identity == nil || *identity != testJoinIdentity() {
		t.Fatal("root-controlled binding was not retained", err)
	}
	for _, body := range [][]byte{append(body, []byte("{}")...), []byte(`{"unexpected":true}`), make([]byte, (16<<10)+1)} {
		if err := dir.WriteFile(identityFile, body, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadJoinIdentity(path); err == nil {
			t.Fatal("malformed/trailing/oversized identity accepted")
		}
	}
	if err := dir.Chmod(identityFile, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadJoinIdentity(path); err == nil {
		t.Fatal("writable ownership binding accepted")
	}
}

func TestJoinMetadataInspectionErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "machine.keytab")
	for _, tt := range []struct {
		name string
		read func() error
	}{
		{name: "identity", read: func() error {
			_, err := ReadJoinIdentityFile(path, filepath.Join(dir, "invalid\x00identity"))
			return err
		}},
		{name: "pending", read: func() error {
			return CheckJoinPending(filepath.Join(dir, "invalid\x00keytab"))
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.read()
			if runtime.GOOS == "windows" {
				if !errors.Is(err, syscall.EINVAL) || !strings.HasPrefix(err.Error(), "resolve ") {
					t.Fatalf("expected path resolution to reject NUL before inspection, got %v", err)
				}
				return
			}
			if cause, ok := errors.AsType[*os.PathError](errors.Unwrap(err)); !ok || cause.Op != "lstat" {
				t.Fatalf("expected a wrapped lstat error, got %v", err)
			}
		})
	}
}

func openKeytabFixtureRoot(t *testing.T) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

func TestCheckJoinPendingStrictValidation(t *testing.T) {
	if err := CheckJoinPending(""); err == nil {
		t.Fatal("CheckJoinPending(\"\") succeeded, want error")
	}
	dir := openKeytabFixtureRoot(t)
	keytabPath := filepath.Join(dir.Name(), "machine.keytab")
	pendingFile := filepath.Base(JoinPendingPath(keytabPath))
	for _, body := range [][]byte{
		[]byte(`{"version":1,"recovery_directory":"/var/lib/adbind","extra":true}`),
		[]byte(`{"version":1,"recovery_directory":"/var/lib/adbind"}{}`),
		[]byte(`{"version":1,"recovery_directory":"/var/lib/adbind\ninjected"}`),
	} {
		if err := dir.WriteFile(pendingFile, body, 0o644); err != nil {
			t.Fatal(err)
		}
		err := CheckJoinPending(keytabPath)
		if err == nil || strings.Contains(err.Error(), "recovery_required") {
			t.Fatalf("malformed pending marker %q = %v, want invalid marker error", body, err)
		}
	}
}
