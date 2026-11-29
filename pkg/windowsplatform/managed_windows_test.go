package windowsplatform

import "testing"

func TestServiceSID(t *testing.T) {
	t.Parallel()

	const trustedInstallerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	for _, name := range []string{"TrustedInstaller", "trustedinstaller"} {
		t.Run(name, func(t *testing.T) {
			got, err := ServiceSID(name)
			if err != nil || got != trustedInstallerSID {
				t.Fatalf("ServiceSID(%q) = %q, %v; want %q", name, got, err, trustedInstallerSID)
			}
		})
	}
}
