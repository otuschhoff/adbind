package windowsplatform

import (
	"maps"
	"testing"

	"golang.org/x/sys/windows"
)

func TestExplicitAllowGrants(t *testing.T) {
	t.Parallel()
	const service = "S-1-5-80-1234-2345-3456-4567-5678"
	want := map[string]ExplicitGrant{
		"S-1-5-18":     {Mask: windows.GENERIC_ALL},
		"S-1-5-32-544": {Mask: 0x1f0001},
		service:        {Mask: 0x1200a9, Flags: windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE},
	}
	for _, sddl := range []string{
		"D:P(A;;GA;;;SY)(A;;0x1f0001;;;BA)(A;OICI;0x1200a9;;;" + service + ")",
		"D:P(A;OICI;0x1200a9;;;" + service + ")(A;;0x1f0001;;;BA)(A;;GA;;;SY)",
	} {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		acl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		got, err := ExplicitAllowGrants(acl)
		if err != nil || !maps.Equal(got, want) {
			t.Fatalf("ExplicitAllowGrants(%q) = %v, %v; want %v", sddl, got, err, want)
		}
	}
}

func TestExplicitAllowGrantsRejectsUnexpectedDACL(t *testing.T) {
	t.Parallel()
	for name, sddl := range map[string]string{
		"duplicate sid":    "D:(A;;GA;;;SY)(A;;GA;;;S-1-5-18)",
		"deny ace":         "D:(D;;GA;;;SY)",
		"object allow ace": "D:(OA;;GA;fa682f29-218d-439e-ac26-2ffd3c2d7d37;;SY)",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sd, err := windows.SecurityDescriptorFromString(sddl)
			if err != nil {
				t.Fatal(err)
			}
			acl, _, err := sd.DACL()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ExplicitAllowGrants(acl); err == nil {
				t.Fatalf("accepted %q", sddl)
			}
		})
	}
	if _, err := ExplicitAllowGrants(nil); err == nil {
		t.Fatal("accepted a null DACL")
	}
}
