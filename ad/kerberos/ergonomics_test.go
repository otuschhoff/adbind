package kerberos

import (
	"errors"
	"testing"

	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/iana/flags"
)

func TestInitMutualSecContextAndOptionConstant(t *testing.T) {
	t.Parallel()

	if APOptionMutualRequired != flags.APOptionMutualRequired {
		t.Fatalf("APOptionMutualRequired = %d, want %d", APOptionMutualRequired, flags.APOptionMutualRequired)
	}
	if _, _, err := InitMutualSecContext(nil, "host/dc.example.test", nil); err == nil {
		t.Fatal("InitMutualSecContext(nil) succeeded")
	}

	owner, _ := fixtureOwner(t, nil, &fixture{})
	defer func() { _ = owner.Close(t.Context()) }()
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()

	sc, err := lease.NewSecurityContext(t.Context(), "host/dc.example.test@EXAMPLE.TEST")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sc.DeleteSecContext() }()

	token, more, err := InitMutualSecContext(sc, "host/dc.example.test@EXAMPLE.TEST", nil)
	if err != nil || !more || len(token) == 0 {
		t.Fatalf("InitMutualSecContext = (len=%d, more=%v, err=%v)", len(token), more, err)
	}
}

func TestEnctypeStrengthClassification(t *testing.T) {
	t.Parallel()

	if got := (EnctypeMetadata{}).Strength(); got != EnctypeStrengthUnknown {
		t.Fatalf("zero EnctypeMetadata.Strength() = %q, want %q", got, EnctypeStrengthUnknown)
	}
	for _, id := range []int32{
		etypeid.AES128_CTS_HMAC_SHA1_96,
		etypeid.AES256_CTS_HMAC_SHA1_96,
		etypeid.AES128_CTS_HMAC_SHA256_128,
		etypeid.AES256_CTS_HMAC_SHA384_192,
		etypeid.CAMELLIA128_CTS_CMAC,
		etypeid.CAMELLIA256_CTS_CMAC,
	} {
		meta := enctypeMetadata(id, MetadataTicket)
		if meta.Strength() != EnctypeStrengthModern || ClassifyEnctype(id) != EnctypeStrengthModern {
			t.Errorf("enctype %d classified as %q, want modern", id, meta.Strength())
		}
	}
	for _, id := range []int32{
		etypeid.DES_CBC_CRC,
		etypeid.DES_CBC_MD5,
		etypeid.DES3_CBC_SHA1,
		etypeid.DES_EDE3_CBC_ENV_OID,
		etypeid.DES3_CBC_SHA1_KD,
		etypeid.RC4_HMAC,
		etypeid.RC4_HMAC_EXP,
	} {
		meta := enctypeMetadata(id, MetadataTicket)
		if meta.Strength() != EnctypeStrengthLegacy || ClassifyEnctype(id) != EnctypeStrengthLegacy {
			t.Errorf("enctype %d classified as %q, want legacy", id, meta.Strength())
		}
	}
	unknown := enctypeMetadata(98765, MetadataTicket)
	if unknown.Strength() != EnctypeStrengthUnknown {
		t.Fatalf("unknown enctype classified as %q, want unknown", unknown.Strength())
	}
}

func TestResolvePortableFileCCacheCrossPlatform(t *testing.T) {
	t.Parallel()

	// Darwin cases.
	res, err := resolvePortableFileCCache("FILE:/tmp/mycc", "DIR:/ignored", "darwin", 501)
	if err != nil || res.Source != CCacheSourceOverride || res.Path != "/tmp/mycc" {
		t.Fatalf("darwin override FILE: %+v %v", res, err)
	}
	res, err = resolvePortableFileCCache("", "FILE:/var/tmp/cc_501", "darwin", 501)
	if err != nil || res.Source != CCacheSourceKRB5CCNAME || res.Path != "/var/tmp/cc_501" {
		t.Fatalf("darwin KRB5CCNAME FILE: %+v %v", res, err)
	}
	res, err = resolvePortableFileCCache("", "", "darwin", 501)
	if err != nil || res.Source != CCacheSourceDefault || res.Path != "/tmp/krb5cc_501" {
		t.Fatalf("darwin default fallback: %+v %v", res, err)
	}
	res, err = resolvePortableFileCCache("KCM:501", "", "darwin", 501)
	if !errors.Is(err, ErrCCacheDestination) || res.Reason != "unsupported_scheme:KCM" {
		t.Fatalf("darwin KCM rejected: %+v %v", res, err)
	}
	// Darwin relative override and KRB5CCNAME both fail closed with relative_path.
	res, err = resolvePortableFileCCache("relative/cc", "", "darwin", 501)
	if !errors.Is(err, ErrCCacheDestination) || res.Source != CCacheSourceOverride || res.Reason != "relative_path" {
		t.Fatalf("darwin relative override: %+v %v", res, err)
	}
	res, err = resolvePortableFileCCache("FILE:relative", "", "darwin", 501)
	if !errors.Is(err, ErrCCacheDestination) || res.Source != CCacheSourceOverride || res.Reason != "relative_path" {
		t.Fatalf("darwin FILE:relative override: %+v %v", res, err)
	}
	res, err = resolvePortableFileCCache("", "relative/cc", "darwin", 501)
	if !errors.Is(err, ErrCCacheDestination) || res.Source != CCacheSourceKRB5CCNAME || res.Reason != "relative_path" {
		t.Fatalf("darwin relative KRB5CCNAME: %+v %v", res, err)
	}

	// Windows cases (including drive letters vs ccache schemes).
	res, err = resolvePortableFileCCache(`C:\Users\alice\krb5cc`, "", "windows", 0)
	if err != nil || res.Source != CCacheSourceOverride || res.Path != `C:\Users\alice\krb5cc` {
		t.Fatalf("windows drive path: %+v %v", res, err)
	}
	res, err = resolvePortableFileCCache(`FILE:C:\Users\alice\krb5cc`, "", "windows", 0)
	if err != nil || res.Source != CCacheSourceOverride || res.Path != `C:\Users\alice\krb5cc` {
		t.Fatalf("windows FILE: drive path: %+v %v", res, err)
	}
	res, err = resolvePortableFileCCache("", `file:D:/temp/cc`, "windows", 0)
	if err != nil || res.Source != CCacheSourceKRB5CCNAME || res.Path != `D:\temp\cc` {
		t.Fatalf("windows KRB5CCNAME lowercase file: %+v %v", res, err)
	}
	for _, tc := range []struct {
		name     string
		override string
		env      string
		want     string
	}{
		{name: "windows missing config", want: "not_configured"},
		{name: "windows DIR scheme", override: `DIR:C:\temp`, want: "unsupported_scheme:DIR"},
		{name: "windows KEYRING scheme", env: "KEYRING:persistent:1000", want: "unsupported_scheme:KEYRING"},
		{name: "windows KCM scheme", env: "KCM:1000", want: "unsupported_scheme:KCM"},
		{name: "windows relative KRB5CCNAME", env: `relative\cc`, want: "relative_path"},
		{name: "windows empty FILE scheme", override: "FILE:", want: "invalid_path"},
		{name: "windows root only", override: `C:\`, want: "invalid_path"},
		{name: "windows trailing backslash", override: `C:\Users\alice\`, want: "invalid_path"},
		{name: "windows empty segment", override: `C:\Users\\alice\cc`, want: "invalid_path"},
		{name: "windows parent traversal", override: `C:\Users\..\cc`, want: "invalid_path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, gotErr := resolvePortableFileCCache(tc.override, tc.env, "windows", 0)
			if !errors.Is(gotErr, ErrCCacheDestination) || got.Reason != tc.want {
				t.Fatalf("got (%+v, %v), want ErrCCacheDestination with reason %q", got, gotErr, tc.want)
			}
		})
	}

	// Unsupported OS fails closed with ErrCCacheUnsupported.
	if _, err := resolvePortableFileCCache("/tmp/cc", "", "freebsd", 1000); !errors.Is(err, ErrCCacheUnsupported) {
		t.Fatalf("freebsd err = %v, want ErrCCacheUnsupported", err)
	}
}
