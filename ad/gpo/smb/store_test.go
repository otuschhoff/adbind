package smb

import (
	"context"
	"io/fs"
	"strings"
	"testing"
	"time"

	smb2 "github.com/oiweiwei/go-smb2.fork"

	"github.com/otuschhoff/adbind/ad/gpo"
	"github.com/otuschhoff/adbind/ad/kerberos"
	krbclient "github.com/otuschhoff/gokrb5/v9/client"
)

func TestNormalizeSMBPath(t *testing.T) {
	t.Parallel()

	valid := []struct {
		in   string
		want string
	}{
		{`example.com\Policies\{GUID}\GPT.INI`, `example.com\Policies\{GUID}\GPT.INI`},
		{"example.com/Policies/{GUID}/GPT.INI", `example.com\Policies\{GUID}\GPT.INI`},
		{"/example.com/Policies/{GUID}", `example.com\Policies\{GUID}`},
		{`\example.com\Policies\{GUID}\Machine\Registry.pol`, `example.com\Policies\{GUID}\Machine\Registry.pol`},
		{"example.com//Policies/./{GUID}", `example.com\Policies\{GUID}`},
	}
	for _, tc := range valid {
		got, err := normalizeSMBPath(tc.in)
		if err != nil {
			t.Fatalf("normalizeSMBPath(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("normalizeSMBPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		".",
		"/",
		`\`,
		"..",
		"../secret",
		"example.com/../../etc/passwd",
		"example.com/Policies\x00/GPT.INI",
		"example.com/Policies\n/GPT.INI",
		"example.com/Policies/GPT.INI\n",
		"\r\nexample.com/Policies/GPT.INI",
		"C:/Windows/System32",
		"example.com/file.txt:stream",
		"example.com/Policies/*/GPT.INI",
		"example.com/Policies/?/GPT.INI",
		`example.com\Policies\<bad>\GPT.INI`,
		`example.com\Policies\"bad"\GPT.INI`,
		`example.com\Policies\bad|pipe\GPT.INI`,
		strings.Repeat("a", maxSMBPathBytes+1),
	}
	for _, in := range invalid {
		if got, err := normalizeSMBPath(in); err == nil {
			t.Fatalf("normalizeSMBPath(%q) = %q, want error", in, got)
		}
	}
}

func TestDialValidation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dummyCreds := &kerberos.Credentials{}
	dummyKrb := &krbclient.Client{}

	var nilCtx context.Context
	if _, err := Dial(nilCtx, Options{Host: "dc01.example.com", Kerberos: dummyKrb}); err == nil {
		t.Fatal("expected error for nil context")
	}
	if _, err := Dial(ctx, Options{Kerberos: dummyKrb}); err == nil {
		t.Fatal("expected error for empty host")
	}
	if _, err := Dial(ctx, Options{Host: "dc01.example.com", Port: -1, Kerberos: dummyKrb}); err == nil {
		t.Fatal("expected error for negative port")
	}
	if _, err := Dial(ctx, Options{Host: "dc01.example.com", Port: 70000, Kerberos: dummyKrb}); err == nil {
		t.Fatal("expected error for out-of-range port")
	}
	if _, err := Dial(ctx, Options{Host: "dc01.example.com"}); err == nil {
		t.Fatal("expected error when neither Credentials nor Kerberos is set")
	}
	if _, err := Dial(ctx, Options{Host: "dc01.example.com", Credentials: dummyCreds, Kerberos: dummyKrb}); err == nil {
		t.Fatal("expected error when both Credentials and Kerberos are set")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Dial(canceled, Options{Host: "dc01.example.com", Kerberos: dummyKrb}); err == nil {
		t.Fatal("expected error for pre-canceled context")
	}
	for _, badShare := range []string{`SYSVOL\..\ADMIN$`, "SYSVOL/sub", "SYSVOL\n"} {
		if _, err := Dial(ctx, Options{Host: "dc01.example.com", Share: badShare, Kerberos: dummyKrb}); err == nil {
			t.Fatalf("expected error for invalid share %q", badShare)
		}
	}
	for _, badHost := range []string{"dc01.example.com:445", "dc01\n", "dc01/sysvol", `dc01\sysvol`, "dc01 evil"} {
		if _, err := Dial(ctx, Options{Host: badHost, Kerberos: dummyKrb}); err == nil {
			t.Fatalf("expected error for invalid host %q", badHost)
		}
	}
	if _, err := Dial(ctx, Options{Host: "dc01.example.com", SPN: "cifs/dc01\r\n", Kerberos: dummyKrb}); err == nil {
		t.Fatal("expected error for SPN containing control characters")
	}
	for _, ipv6Host := range []string{"2001:db8::1", "[2001:db8::1]"} {
		normHost, port, share, spn, err := normalizeDialOptions(Options{Host: ipv6Host})
		if err != nil {
			t.Fatalf("normalizeDialOptions(%q) unexpected error: %v", ipv6Host, err)
		}
		if normHost != "2001:db8::1" || port != DefaultPort || share != DefaultShare || spn != "cifs/2001:db8::1" {
			t.Fatalf("normalizeDialOptions(%q) = (%q, %d, %q, %q)", ipv6Host, normHost, port, share, spn)
		}
	}
}

func TestStoreClosedAndNilGuards(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	var nilStore *Store
	if err := nilStore.Close(); err != nil {
		t.Fatalf("nil Store.Close() = %v, want nil", err)
	}
	if _, err := nilStore.ReadDir(ctx, "example.com"); err == nil {
		t.Fatal("expected error from nil Store.ReadDir")
	}

	wrapped := WrapShare(nil)
	if err := wrapped.Close(); err != nil {
		t.Fatalf("WrapShare(nil).Close() = %v, want nil", err)
	}
	if err := wrapped.Close(); err != nil {
		t.Fatalf("second Close() = %v, want nil", err)
	}
	if _, err := wrapped.ReadFile(ctx, "example.com/GPT.INI"); err == nil {
		t.Fatal("expected error from closed Store.ReadFile")
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	s := &Store{}
	if _, err := s.ReadDir(canceled, "example.com"); err == nil || !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("expected context canceled error, got %v", err)
	}
	oversized := make([]byte, gpo.MaxSYSVOLFileBytes+1)
	if err := s.WriteFile(ctx, "example.com/GPT.INI", oversized); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversized WriteFile error, got %v", err)
	}
}

type stubFileInfo struct {
	fs.FileInfo
	name  string
	isDir bool
}

func (s stubFileInfo) Name() string { return s.name }
func (s stubFileInfo) IsDir() bool  { return s.isDir }

func TestStoreCloseDrainsInFlightOpAndDirFilter(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := WrapShare(&smb2.Share{})
	if _, _, err := s.beginShareOp(ctx, "example.com/GPT.INI"); err != nil {
		t.Fatalf("beginShareOp() error: %v", err)
	}

	closedDone := make(chan error, 1)
	go func() {
		closedDone <- s.Close()
	}()

	// New operations must be rejected immediately once Close marks the store closed.
	deadline := time.Now().Add(time.Second)
	for {
		if _, _, opErr := s.beginShareOp(ctx, "example.com/GPT.INI"); opErr != nil {
			break
		}
		if time.Now().After(deadline) {
			s.endShareOp()
			t.Fatal("timed out waiting for Store.Close to reject new operations")
		}
		time.Sleep(time.Millisecond)
	}

	s.endShareOp()
	if closeErr := <-closedDone; closeErr != nil {
		t.Fatalf("Store.Close() error: %v", closeErr)
	}

	infos := []fs.FileInfo{
		nil,
		stubFileInfo{name: ".", isDir: true},
		stubFileInfo{name: "..", isDir: true},
		stubFileInfo{name: "Machine", isDir: true},
		stubFileInfo{name: "GPT.INI", isDir: false},
	}
	got := appendFilteredDirEntries(nil, infos, 1)
	if len(got) != 1 || got[0].Name != "Machine" || !got[0].IsDir {
		t.Fatalf("appendFilteredDirEntries = %+v, want [Machine]", got)
	}
}
