//go:build linux

package config

import "testing"

func TestAutomountPageSizeDefaultsAndSnapshots(t *testing.T) {
	for _, test := range []struct {
		fields            string
		legacy, automount int
	}{
		{"", 1000, 500},
		{"ldap: {page_size: 0}\n", 1000, 500},
		{"ldap: {page_size: 1000}\n", 1000, 1000},
		{"ldap: {page_size: 5000}\n", 5000, 1000},
		{"ldap: {page_size: 123}\n", 123, 123},
	} {
		cfg := automountPlan(t, test.fields)
		for _, snapshot := range []*Config{cfg, cfg.Snapshot()} {
			policy, err := snapshot.EffectiveAutomountSync()
			if err != nil || snapshot.LDAP.PageSize != test.legacy || snapshot.AutomountPageSize() != test.automount || policy.PageSize != test.automount {
				t.Fatal("reader paging lost explicit/default distinction or changed legacy paging", test, policy, err)
			}
		}
	}
	if size := (&Config{LDAP: LDAPConfig{PageSize: 1000}}).AutomountPageSize(); size != 1000 {
		t.Fatal("explicit programmatic page size was replaced by omitted default")
	}
}
