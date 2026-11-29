package windowsinstall

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestValidateInstallationMutexDACL(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		dacl string
		ok   bool
	}{
		{name: "both native mask forms", dacl: "D:P(A;;0x1f0001;;;BA)(A;;GA;;;SY)", ok: true},
		{name: "missing trustee", dacl: "D:P(A;;GA;;;SY)"},
		{name: "unexpected trustee", dacl: "D:P(A;;GA;;;SY)(A;;GA;;;WD)"},
		{name: "different rights", dacl: "D:P(A;;GA;;;SY)(A;;GR;;;BA)"},
		{name: "inheritance flags", dacl: "D:P(A;;GA;;;SY)(A;OI;GA;;;BA)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			sd, err := windows.SecurityDescriptorFromString(tt.dacl)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateInstallationMutexDACL(sd); (err == nil) != tt.ok {
				t.Fatalf("validateInstallationMutexDACL(%q) = %v; want success %t", tt.dacl, err, tt.ok)
			}
		})
	}
}
