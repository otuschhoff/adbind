package windowsjoin

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsJoinDefaultPaths(t *testing.T) {
	data, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(data, "adbind-provisioning", "secrets")
	for _, test := range []struct {
		options           Options
		keytab, ownership string
	}{
		{Options{}, filepath.Join(root, "adbind.keytab"), filepath.Join(root, "ownership.json")},
		{Options{Keytab: `C:\Private\chosen.keytab`}, `C:\Private\chosen.keytab`, `C:\Private\ownership.json`},
		{Options{OwnershipRecord: `C:\Private\chosen.json`}, `C:\Private\adbind.keytab`, `C:\Private\chosen.json`},
		{Options{Keytab: `C:\A\chosen.keytab`, OwnershipRecord: `C:\B\chosen.json`}, `C:\A\chosen.keytab`, `C:\B\chosen.json`},
		{Options{Resume: strings.Repeat("a", 32)}, "", filepath.Join(root, "ownership.json")},
		{Options{Resume: strings.Repeat("a", 32), OwnershipRecord: `C:\Private\chosen.json`}, "", `C:\Private\chosen.json`},
	} {
		keytab, ownership, err := DefaultWindowsJoinPaths(test.options)
		if err != nil || keytab != test.keytab || ownership != test.ownership {
			t.Fatal("incorrect private provisioning paths", keytab, ownership, err)
		}
	}
	uncreated := filepath.Join(t.TempDir(), "uncreated")
	if _, _, err := DefaultWindowsJoinPaths(Options{Keytab: filepath.Join(uncreated, "chosen.keytab")}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(uncreated); !os.IsNotExist(err) {
		t.Fatal("default resolution created output artifacts", err)
	}
}

func TestWindowsJoinPhysicalDNSDomainRead(t *testing.T) {
	if domain, err := hostDNSDomain(); err != nil || strings.ContainsAny(domain, "\x00\r\n") {
		t.Fatal("native host DNS domain detection failed", err)
	}
}

func TestWindowsJoinExplicitResolutionIsLocalAndResumePinned(t *testing.T) {
	o := testOptions()
	resolved, err := ResolveWindowsOptions(t.Context(), o, nil)
	if err != nil || resolved != o {
		t.Fatal("explicit flags unexpectedly need discovery/prompt", resolved, err)
	}
	o.Resume = strings.Repeat("a", 32)
	o.Account, o.OU, o.Keytab = "", "", ""
	resolved, err = ResolveWindowsOptions(t.Context(), o, nil)
	if err != nil || resolved != o {
		t.Fatal("resume changed recorded inputs or owning DC", resolved, err)
	}
	o.User = ""
	if _, err := ResolveWindowsOptions(t.Context(), o, nil); err == nil {
		t.Fatal("missing username accepted without prompt")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ResolveWindowsOptions(ctx, Options{}, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled resolution continued", err)
	}
}
