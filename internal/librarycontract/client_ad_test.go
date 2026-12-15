package librarycontract

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/ldap/v3"
)

func combinedExternalCache(t *testing.T, legacy adclient.KeytabOptions, kdc string) (string, []byte) {
	t.Helper()
	config := krb5.Config{
		Keytab: legacy.Keytab, Principal: legacy.Principal, DNSDomain: legacy.Discovery.Domain,
	}
	owner, err := krb5.NewMachineService(nil, "", config, kdc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if shutdownErr := owner.Shutdown(ctx); shutdownErr != nil {
			t.Error(shutdownErr)
		}
	})
	lease, _, err := owner.AcquireClient(t.Context(), config, kdc, false)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	var snapshot *credentials.CCache
	if useErr := lease.Use(t.Context(), func(value *client.Client) error {
		var cacheErr error
		snapshot, cacheErr = value.CCache()
		return cacheErr
	}); useErr != nil {
		t.Fatal(useErr)
	}
	defer func() {
		for _, entry := range snapshot.GetEntries() {
			clear(entry.Key.KeyValue)
			clear(entry.Ticket)
			clear(entry.SecondTicket)
		}
	}()
	body, err := snapshot.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "borrowed.ccache")
	if err := os.WriteFile(path, body, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(body) })
	return path, body
}

func TestSDKADCompositionSharesAuthenticatedRawAndTypedReads(t *testing.T) {
	t.Parallel()
	for _, protection := range []string{"tls", "gss_seal"} {
		for _, source := range []string{"explicit-keytab", "discovered-keytab", "external-ccache", "policy-ccache-fallback"} {
			t.Run(protection+"/"+source, func(t *testing.T) {
				legacy, machine := combinedFixture(t)
				resolver, ok := legacy.Discovery.Resolver.(combinedResolver)
				if !ok {
					t.Fatal("unexpected fixture resolver")
				}
				server := combinedDNSReplies(t, func() combinedResolver { return resolver }, true)
				bootstrap, err := netip.ParseAddrPort(server)
				if err != nil {
					t.Fatal(err)
				}
				credentials := kerberos.Options{Keytab: legacy.Keytab, Principal: legacy.Principal, Realm: legacy.Realm}
				var cacheBody []byte
				switch source {
				case "discovered-keytab":
					credentials.Principal, credentials.Realm = "", ""
				case "external-ccache", "policy-ccache-fallback":
					path, body := combinedExternalCache(t, legacy, machine.KDC)
					cacheBody = body
					credentials = kerberos.Options{CCache: path}
					if source == "policy-ccache-fallback" {
						credentials.Keytab = filepath.Join(t.TempDir(), "missing.keytab")
						credentials.SourceMethods = []kerberos.Source{kerberos.SourceKeytab, kerberos.SourceCCache}
						credentials.PrincipalMethods = []kerberos.PrincipalMethod{kerberos.PrincipalSource}
					}
				}
				owner, err := adclient.NewAD(adclient.ADOptions{
					DNS: addns.Options{
						Domain: "example.test", RecursionProbeZone: "external.test", Bootstrap: []netip.AddrPort{bootstrap},
						BootstrapMethods: []addns.BootstrapMethod{addns.BootstrapExplicit}, MinSpacing: time.Nanosecond,
						DNS: dns.Options{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
							if address != server && address != "127.0.0.1:53" {
								return nil, errors.New("synthetic unqualified DNS endpoint")
							}
							return (&net.Dialer{}).DialContext(ctx, network, server)
						}},
					},
					Credentials: credentials,
					Trust:       legacy.Trust, Protection: protection,
					ReadProfile: adclient.ReadProfile{MaxEntries: 2000, OperationTimeout: 30 * time.Second},
				})
				if err != nil {
					t.Fatal(err)
				}
				cleanupCombined(t, owner.Close)
				if owner.ReadProfile().MaxEntries != 2000 || owner.ReadProfile().OperationTimeout != 30*time.Second {
					t.Fatal("NewAD dropped the explicit read profile")
				}
				user, err := owner.Users().FindBySAM(t.Context(), "primary")
				if err != nil {
					t.Fatal(err)
				}
				if source == "policy-ccache-fallback" {
					status := owner.Credentials().SourceStatus()
					if !status.Pinned || status.Identity.Source != kerberos.SourceCCache || len(status.Attempts) != 2 || status.Attempts[0].Cause == nil {
						t.Fatal("composed fallback diagnostics lost", status)
					}
				}
				if value, mailErr := user.CanonicalMail(); mailErr != nil || value != "Primary@example.test" {
					t.Fatal(value, mailErr)
				}
				group, err := owner.Groups().FindBySAM(t.Context(), "admins")
				if err != nil || group.SAMAccountName != "admins" {
					t.Fatal(group, err)
				}
				request := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 2, 0, false, "(objectClass=*)",
					[]string{"defaultNamingContext"}, []ldap.Control{ldap.NewControlManageDsaIT(false)})
				expected := *request
				expected.Attributes = append([]string(nil), request.Attributes...)
				expected.Controls = []ldap.Control{ldap.NewControlManageDsaIT(false)}
				rows, err := owner.Search(t.Context(), request)
				if err != nil || len(rows) != 1 || rows[0].DN != "" || !reflect.DeepEqual(*request, expected) {
					t.Fatal("raw root base/request changed", rows, err)
				}
				lease, err := owner.Credentials().Acquire(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				ticket, err := lease.ServiceTicket(t.Context(), "ldap/dc.example.test")
				lease.Release()
				if err != nil || ticket.Service != "ldap/dc.example.test" || machine.ASRequests.Load() != 1 || machine.TGSRequests.Load() != 1 ||
					protection == "tls" && machine.TLSMachines.Load() != 1 || protection == "gss_seal" && machine.SealMachines.Load() != 1 {
					t.Fatal("credential/session was not shared", ticket, err, machine.ASRequests.Load(), machine.TGSRequests.Load())
				}
				refreshed, err := owner.Refresh(t.Context())
				if !errors.Is(err, addns.ErrUnavailable) || refreshed.DNS.Qualified != 1 || len(refreshed.DNS.Issues) == 0 ||
					len(refreshed.LDAP.Candidates) != 1 || len(refreshed.Kerberos.Candidates) != 1 {
					t.Fatal("partial DNS refresh evidence lost", refreshed, err)
				}
				if _, err := owner.Users().FindBySAM(t.Context(), "missing"); !errors.Is(err, directory.ErrNotFound) {
					t.Fatal("usable partial DNS plan discarded", err)
				}
				outage := ldap.NewSearchRequest("DC=example,DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 0, false,
					"(sAMAccountName=outage)", []string{"mail"}, nil)
				if rows, err := owner.Search(t.Context(), outage); rows != nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) {
					t.Fatal("raw partial result became success", rows, err)
				}
				if credentials.CCache != "" {
					if err := owner.Close(t.Context()); err != nil {
						t.Fatal(err)
					}
					actual, err := os.ReadFile(credentials.CCache)
					if err != nil || !bytes.Equal(actual, cacheBody) {
						t.Fatal("composed owner modified or removed external cache", err)
					}
				}
			})
		}
	}
}
