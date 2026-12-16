package smb

import (
	"context"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/kerberos"
	krbclient "github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/gssapi"
)

func TestNormalizeSMBPath(t *testing.T) {
	t.Parallel()

	valid := []struct {
		in   string
		want string
	}{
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
		"C:/Windows/System32",
		"example.com/file.txt:stream",
	}
	for _, in := range invalid {
		if got, err := normalizeSMBPath(in); err == nil {
			t.Fatalf("normalizeSMBPath(%q) = %q, want error", in, got)
		}
	}
}

func TestSMBParentDir(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   string
		want string
	}{
		{`example.com\Policies\{GUID}\GPT.INI`, `example.com\Policies\{GUID}`},
		{`GPT.INI`, ""},
		{`\GPT.INI`, ""},
	}
	for _, tc := range cases {
		if got := smbParentDir(tc.in); got != tc.want {
			t.Fatalf("smbParentDir(%q) = %q, want %q", tc.in, got, tc.want)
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
}

func TestRawKerberosInitiatorGuards(t *testing.T) {
	t.Parallel()

	init := newRawKerberosInitiator(context.Background(), nil, "cifs/dc01.example.com")
	if !init.OID().Equal(gssapi.OIDSPNEGO.OID()) {
		t.Fatalf("OID() = %v, want %v", init.OID(), gssapi.OIDSPNEGO.OID())
	}
	if _, err := init.InitSecContext(); err == nil {
		t.Fatal("expected error for nil kerberos client")
	}
	if _, err := init.AcceptSecContext([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for AcceptSecContext before InitSecContext")
	}
	if got := init.Sum([]byte("test")); got != nil {
		t.Fatalf("Sum() = %x, want nil", got)
	}
	if got := init.SessionKey(); got != nil {
		t.Fatalf("SessionKey() = %x, want nil", got)
	}

	emptySPN := newRawKerberosInitiator(context.Background(), &krbclient.Client{}, "")
	if _, err := emptySPN.InitSecContext(); err == nil {
		t.Fatal("expected error for empty SPN")
	}
}
