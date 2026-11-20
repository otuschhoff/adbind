package windowsinstall

import (
	"path/filepath"
	"testing"

	ole "github.com/go-ole/go-ole"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func TestW14NativeFirewallObjectWithoutPublication(t *testing.T) {
	p := &Plan{
		Name: "adbind-w14-object", Paths: windowsplatform.Paths{InstallDir: `C:\Program Files\adbind-w14-object`},
		Settings: config.WindowsSettings{
			DNS:      config.EffectiveListener{Enabled: true, Address: "192.0.2.10", Port: 10053, Transports: []string{"tcp", "udp"}, AllowedClients: []string{"192.0.2.0/24"}},
			Kerberos: config.EffectiveListener{Address: "127.0.0.1"},
			LDAP:     config.EffectiveListener{Address: "127.0.0.1"},
		},
	}
	desired, err := firewallPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	// Only construct detached COM objects and read the collection. Never Add.
	if err := withFirewall(func(rules *ole.IDispatch) error {
		for _, rule := range desired {
			item, err := createFirewallRule(rule)
			if err != nil {
				return err
			}
			err = checkFirewallRule(item, rule)
			item.Release()
			if err != nil {
				return err
			}
			if rule.ApplicationName != filepath.Join(p.Paths.InstallDir, "adbind.exe") {
				t.Fatal("unexpected application restriction")
			}
			item, found, err := firewallItem(rules, rule.Name)
			if found {
				item.Release()
				t.Fatal("detached firewall object was unexpectedly published")
			}
			if err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
