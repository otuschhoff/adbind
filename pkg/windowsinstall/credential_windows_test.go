package windowsinstall

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/gokrb5/v8/keytab"
	"github.com/otuschhoff/gokrb5/v8/krberror"
	"github.com/otuschhoff/gokrb5/v8/messages"
)

func TestW14CurrentUserMachineTGT(t *testing.T) {
	if *nativeKeytab == "" || *nativeDomain == "" {
		t.Skip("explicit consenting read-only inputs required")
	}
	body, err := netutil.ReadPrivateFile(*nativeKeytab, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	kt := keytab.New()
	if unmarshalErr := kt.Unmarshal(body); unmarshalErr != nil {
		t.Fatal("invalid test input")
	}
	defer func() {
		for i := range kt.Entries {
			clear(kt.Entries[i].Key.KeyValue)
		}
	}()
	identity, err := keytabutil.SelectPrincipal(keytabutil.Metadata(kt), "", "W14-QUALIFIER", *nativeDomain)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	_, records, err := net.DefaultResolver.LookupSRV(ctx, "kerberos", "tcp", *nativeDomain)
	if err != nil || len(records) == 0 {
		t.Fatal("OS KDC discovery failed", err)
	}
	resolver := dns.NewResolverWithOptions(nil, dns.ResolverOptions{PrimaryDomain: *nativeDomain})
	for _, override := range []string{"", strings.TrimSuffix(records[0].Target, ".")} {
		t.Run("override-"+override, func(t *testing.T) {
			cfg := krb5.Config{Keytab: *nativeKeytab, Principal: identity.Principal, DNSDomain: *nativeDomain, Resolver: resolver}
			service := krb5.NewContextService(ctx, nil, cfg, override)
			lease, _, err := service.AcquireClient(ctx, cfg, override, false)
			if lease != nil {
				lease.Release()
			}
			cleanup, cleanupCancel := context.WithTimeout(context.Background(), 2*time.Second)
			shutdownErr := service.Shutdown(cleanup)
			cleanupCancel()
			if err != nil {
				var protocol messages.KRBError
				var kerberos krberror.Krberror
				switch {
				case errors.As(err, &protocol):
					t.Errorf("KDC protocol failure code=%d", protocol.ErrorCode)
				case errors.As(err, &kerberos):
					t.Errorf("Kerberos failure root=%s depth=%d", kerberos.RootCause, len(kerberos.EText))
				default:
					t.Errorf("machine TGT failure type=%T", err)
				}
			}
			if shutdownErr != nil {
				t.Errorf("client shutdown failure type=%T", shutdownErr)
			}
		})
	}
	t.Run("protected-live-domain", func(t *testing.T) {
		config := domain.Config{
			DNSDomain: *nativeDomain, KerberosKeytab: *nativeKeytab, KerberosPrincipal: identity.Principal,
			Protection: "gss_seal", ExternalInfrastructure: true, IsolatedKerberos: true, FollowDiscovery: true,
			LDAPProxyReads: true, DisableLDAPAutoRefresh: true,
		}
		current, err := domain.New(nil, config)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := current.Close(); err != nil {
				t.Error(err)
			}
		}()
		if err := current.Start(ctx, config); err != nil {
			t.Fatal(err)
		}
		if err := current.WaitFor(ctx, domain.TargetLDAPOnline); err != nil {
			t.Fatal("protected machine bind did not become ready", err)
		}
		for _, role := range []dcrouter.DCRole{dcrouter.DCRoleDNS, dcrouter.DCRoleKRB, dcrouter.DCRoleLDAP} {
			health := current.RuntimeHealth(role)
			t.Logf("verified domain role=%d state=%s reason=%s", role, health.Status, health.Reason)
			for _, controller := range current.Router().GetAllDCsWithRole(role) {
				state := current.Router().Health(controller.FQDN, role)
				t.Logf("controller role=%d host=%s state=%s reason=%s", role, controller.FQDN, state.Status, state.Reason)
				for _, address := range controller.IPs {
					state = current.Router().Health(address.String(), role)
					t.Logf("endpoint role=%d host=%s state=%s reason=%s", role, address, state.Status, state.Reason)
				}
			}
		}
	})
}
