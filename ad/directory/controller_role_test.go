package directory_test

import (
	"context"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

func TestVerifyControllerRole(t *testing.T) {
	t.Parallel()

	const (
		domainBase = "DC=example,DC=test"
		configNC   = "CN=Configuration,DC=example,DC=test"
		settingsDN = "CN=NTDS Settings,CN=DC1,CN=Servers,CN=Default-First-Site-Name,CN=Sites," + configNC
	)
	for _, tc := range []struct {
		name     string
		isRODC   string
		wantRODC bool
		wantErr  bool
	}{
		{name: "writable DC", isRODC: "FALSE", wantRODC: false},
		{name: "RODC", isRODC: "TRUE", wantRODC: true},
		{name: "missing msDS-isRODC", isRODC: "", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			q := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
				if req.BaseDN == "" {
					return []adldap.Entry{{
						DN: "",
						Attributes: []adldap.Attribute{
							{Name: "defaultNamingContext", Values: [][]byte{[]byte(domainBase)}},
							{Name: "dnsHostName", Values: [][]byte{[]byte("DC1.example.test")}},
							{Name: "configurationNamingContext", Values: [][]byte{[]byte(configNC)}},
							{Name: "dsServiceName", Values: [][]byte{[]byte(settingsDN)}},
						},
					}}, nil
				}
				return []adldap.Entry{{
					DN:         settingsDN,
					Attributes: []adldap.Attribute{{Name: "msDS-isRODC", Values: [][]byte{[]byte(tc.isRODC)}}},
				}}, nil
			})
			info, err := directory.VerifyControllerRole(t.Context(), q, domainBase, "dc1.example.test")
			if tc.wantErr {
				if !errors.Is(err, directory.ErrMalformed) {
					t.Fatalf("err = %v, want ErrMalformed", err)
				}
				return
			}
			if err != nil || info.IsRODC != tc.wantRODC || info.Host != "dc1.example.test" {
				t.Fatalf("VerifyControllerRole = (%+v, %v)", info, err)
			}
		})
	}
}
