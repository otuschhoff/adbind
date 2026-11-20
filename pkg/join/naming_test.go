package join

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestLinuxJoinNameBoundariesAndSyntax(t *testing.T) {
	for _, name := range []string{"a", "HOST-1", "ABCDEFGHIJKLMNO", "valid_name"} {
		got, err := ValidateComputerName(name)
		if err != nil || got != strings.ToLower(name) {
			t.Fatal("valid base name was not normalized", name, got, err)
		}
	}
	for _, name := range []string{"", "HOST$", "HOST$$", "host.example.com", "host name", "host/name", "HÖST", "host\nbad", "ABCDEFGHIJKLMNOP"} {
		if _, err := ValidateComputerName(name); err == nil {
			t.Fatal("unsafe/overlong explicit base accepted", name)
		}
	}
	if _, err := HostComputerName("ABCDEFGHIJKLMNOP.example.com"); !errors.Is(err, ErrComputerNameTooLong) {
		t.Fatal("16-character host did not require an alternative", err)
	}
	if got, err := HostComputerName("ABCDEFGHIJKLMNO.example.com."); err != nil || got != "abcdefghijklmno" {
		t.Fatal("15-character host label/trailing root was not retained", got, err)
	}
	for _, host := range []string{"", "bad host", "host..example.com", "-host.example.com", "host-.example.com", strings.Repeat("x", 64) + ".example.com"} {
		if _, err := HostComputerName(host); err == nil {
			t.Fatal("invalid physical DNS hostname accepted", host)
		}
	}
}

func TestLinuxJoinAlternativePreservesActualHostnameAndPasswordBytes(t *testing.T) {
	prior := hostnameFunc
	t.Cleanup(func() { hostnameFunc = prior })
	for _, hostname := range []string{"LONGER-PHYSICAL-HOST", "LONGER-PHYSICAL-HOST.example.com", "LONGER-PHYSICAL-HOST.other.example"} {
		hostnameFunc = func() (string, error) { return hostname, nil }
		opts, err := resolveOptions(Options{
			Domain: "example.com", ComputerName: "alt",
			AdminUser: "admin", AdminPassword: " \tadmin password \t ", ComputerPassword: " \tmachine password \t ",
		})
		want := strings.ToLower(hostname)
		if !strings.Contains(want, ".") {
			want += ".example.com"
		}
		if err != nil {
			t.Fatal(err)
		}
		if opts.FQDN != want || opts.ComputerAccount != "ALT$" || opts.ComputerPrincipal != "ALT$@EXAMPLE.COM" ||
			opts.AdminPassword != " \tadmin password \t " || opts.ComputerPassword != " \tmachine password \t " {
			t.Fatal("alternative changed physical identity or password bytes")
		}
		if !slices.Equal(opts.HostSPNs, []string{"host/longer-physical-host", "host/" + want}) ||
			!slices.Contains(opts.KeytabPrincipals, "ALT$") || !slices.Contains(opts.KeytabPrincipals, "host/longer-physical-host") ||
			slices.Contains(opts.KeytabPrincipals, "host/alt") {
			t.Fatal("keytab/directory host SPNs used account override rather than actual host", opts.HostSPNs, opts.KeytabPrincipals)
		}
	}
}

func TestLinuxJoinInvalidNamePrecedesSecretsAndDiscovery(t *testing.T) {
	prior := hostnameFunc
	t.Cleanup(func() { hostnameFunc = prior })
	hostnameFunc = func() (string, error) { return "ABCDEFGHIJKLMNOP.example.com", nil }
	if _, err := resolveOptions(Options{}); !errors.Is(err, ErrComputerNameTooLong) {
		t.Fatal("overlong name reached missing-secret/discovery work", err)
	}
	hostnameFunc = func() (string, error) { return "", errors.New("hostname fixture failure") }
	if _, err := resolveOptions(Options{}); err == nil || !strings.Contains(err.Error(), "read hostname") {
		t.Fatal("hostname failure was silent", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, Options{}); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled operation reached hostname/credentials/discovery", err)
	}
}
