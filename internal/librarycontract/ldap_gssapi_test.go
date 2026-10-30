package librarycontract

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/ad/compat/testldap"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/ldapclient"
	"github.com/otuschhoff/adbind/ad/ldapclient/gssapi"
	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

func TestSDKOptionalGSSAPIBinderProtectedRead(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			kt := keytab.New()
			if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", "synthetic machine credential", time.Now(), 1, 18); err != nil {
				t.Fatal(err)
			}
			body, err := kt.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "machine.keytab")
			if err := os.WriteFile(path, body, 0600); err != nil {
				t.Fatal(err)
			}
			clear(body)
			machine := ldaptest.StartMachine(t, kt, func(request *ber.Packet, principal string) []byte {
				if request.Children[1].Tag != ldap.ApplicationSearchRequest {
					return nil
				}
				if principal == "" {
					t.Error("search before machine authentication")
				}
				id, err := testldap.RequestID(request)
				if err != nil {
					t.Error(err)
					return nil
				}
				entry := testldap.Entry(id, "CN=alice,DC=example,DC=test", map[string][]string{"mail": {"alice@example.test"}})
				done := ldaptest.Result(request, ldap.ApplicationSearchResultDone, 0)
				packet, err := ber.DecodePacketErr(done)
				if err != nil {
					t.Error(err)
					return nil
				}
				controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
				controls.AppendChild(ldap.NewControlPaging(0).Encode())
				packet.AppendChild(controls)
				return append(entry, packet.Bytes()...)
			})
			owner, err := kerberos.New(kerberos.Options{Keytab: path, Principal: "MACHINE$@EXAMPLE.TEST", KDCProvider: kerberos.KDCProviderFunc(func(context.Context, string) ([]string, error) { return []string{machine.KDC}, nil })})
			if err != nil {
				t.Fatal(err)
			}
			binder, err := gssapi.New(owner, "EXAMPLE.TEST")
			if err != nil {
				t.Fatal(err)
			}
			trust, err := ldapclient.NewTrustFromPEM(ldapclient.TrustPolicy{}, machine.CAPEM)
			if err != nil {
				t.Fatal(err)
			}
			client, err := ldapclient.New(ldapclient.Options{Endpoint: machine.URL, Trust: trust, Protection: protection, Binder: binder, Dialer: machine.Server})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				if err := errors.Join(client.Close(ctx), owner.Close(ctx)); err != nil {
					t.Error(err)
				}
			})
			request := ldap.NewSearchRequest("DC=example,DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 0, false, "(objectClass=person)", []string{"mail"}, nil)
			entries, err := client.Search(t.Context(), request)
			if err != nil || len(entries) != 1 {
				t.Fatal("protected SDK binder read", entries, err)
			}
			if protection == "gss_seal" {
				if err := owner.Close(t.Context()); err != nil {
					t.Fatal("sealed session retained setup credentials", err)
				}
				if _, err := client.Search(t.Context(), request); err != nil {
					t.Fatal("sealed context lost self-contained keys", err)
				}
			}
			if err := client.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := owner.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if protection == "tls" && machine.TLSMachines.Load() != 1 || protection == "gss_seal" && machine.SealMachines.Load() != 1 {
				t.Fatal("wrong protection", machine.TLSMachines.Load(), machine.SealMachines.Load())
			}
		})
	}
}
