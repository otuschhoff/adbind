package librarycontract

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/ad/client"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/dns"
	addns "github.com/otuschhoff/adbind/ad/dns/ad"
	"github.com/otuschhoff/adbind/ad/kerberos"
)

func TestSDKADCompositionSharesAuthenticatedRawAndTypedReads(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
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
			owner, err := client.NewAD(client.ADOptions{DNS: addns.Options{
				Domain: "example.test", RecursionProbeZone: "external.test", Bootstrap: []netip.AddrPort{bootstrap}, MinSpacing: time.Nanosecond,
				DNS: dns.Options{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					if address != server && address != "127.0.0.1:53" {
						return nil, errors.New("synthetic unqualified DNS endpoint")
					}
					return (&net.Dialer{}).DialContext(ctx, network, server)
				}}},
				Credentials: kerberos.Options{Keytab: legacy.Keytab, Principal: legacy.Principal, Realm: legacy.Realm},
				Trust:       legacy.Trust, Protection: protection})
			if err != nil {
				t.Fatal(err)
			}
			cleanupCombined(t, owner.Close)
			user, err := owner.Users().FindBySAM(t.Context(), "primary")
			if err != nil {
				t.Fatal(err)
			}
			if value, err := user.CanonicalMail(); err != nil || value != "Primary@example.test" {
				t.Fatal(value, err)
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
		})
	}
}
