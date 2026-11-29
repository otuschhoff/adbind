package krb5

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/gokrb5/v8/client"
	"github.com/otuschhoff/gokrb5/v8/credentials"
	"github.com/otuschhoff/gokrb5/v8/iana/flags"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

func TestLiveADReadOnlyInterop(t *testing.T) {
	domain := strings.ToLower(strings.TrimSpace(os.Getenv("ADBIND_LIVE_AD_DOMAIN")))
	path := os.Getenv("ADBIND_LIVE_KEYTAB")
	if domain == "" || path == "" {
		t.Skip("requires explicit ADBIND_LIVE_AD_DOMAIN and ADBIND_LIVE_KEYTAB; read-only live AD")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	trust, err := ldaptransport.NewTrust(ldaptransport.Policy{CAFile: os.Getenv("ADBIND_LIVE_LDAP_CA_FILE")})
	if err != nil {
		t.Fatal("live LDAP trust unavailable", err)
	}
	dialLDAP := func(host string) (*ldap.Conn, error) {
		tlsConfig, configErr := trust.TLSConfig(host)
		if configErr != nil {
			return nil, configErr
		}
		conn, _, dialErr := ldaptransport.Dial(ctx, "ldap://"+net.JoinHostPort(host, "389"), tlsConfig, nil, nil)
		return conn, dialErr
	}
	kt, err := keytab.Load(path)
	if err != nil {
		t.Fatal("live keytab unavailable")
	}
	principal := ""
	for _, entry := range kt.Entries {
		if !strings.EqualFold(entry.Principal.Realm, domain) {
			continue
		}
		name := strings.Join(entry.Principal.Components, "/")
		if principal == "" || strings.HasSuffix(name, "$") {
			principal = name + "@" + strings.ToUpper(domain)
		}
		if strings.HasSuffix(name, "$") {
			break
		}
	}
	if principal == "" {
		t.Fatal("keytab has no principal in the designated realm")
	}
	discover := func(target string) []string {
		lookup, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		_, records, lookupSRVErr := net.DefaultResolver.LookupSRV(lookup, "kerberos", "tcp", target)
		if lookupSRVErr != nil || len(records) == 0 {
			return nil
		}
		sort.Slice(records, func(first, second int) bool { return records[first].Priority < records[second].Priority })
		var hosts []string
		for _, record := range records {
			hosts = append(hosts, strings.TrimSuffix(record.Target, "."))
		}
		return hosts
	}
	hosts := discover(domain)
	if len(hosts) == 0 {
		t.Fatal("designated realm KDC discovery failed")
	}
	provider := testTopologyProvider{servers: map[string][]string{domain: hosts}}
	SetTopologyProvider(provider)
	t.Cleanup(func() { SetTopologyProvider(nil) })
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	cacheAPI, err := NewMemoryClientCacheWithOptions(ClientCacheOptions{MaxClients: 2, TTL: time.Minute, Now: func() time.Time { return time.Unix(0, clock.Load()) }})
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{cache: cacheAPI, config: NewConfigBuilder(), ticketCache: NewTicketCache()}
	cfg := Config{Principal: principal, Keytab: path, DNSDomain: domain}
	service.Prepare(cfg)
	t.Cleanup(func() {
		drain, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if shutdownErr := service.Shutdown(drain); shutdownErr != nil {
			t.Error("live service did not drain", shutdownErr)
		}
	})
	var workers sync.WaitGroup
	leases := make(chan *ClientLease, 8)
	failures := make(chan error, 8)
	for range 8 {
		workers.Go(func() {
			lease, _, acquireClientErr := service.AcquireClient(ctx, cfg, hosts[0], true)
			if acquireClientErr != nil {
				failures <- acquireClientErr
				return
			}
			leases <- lease
		})
	}
	workers.Wait()
	close(leases)
	close(failures)
	for err := range failures {
		t.Error("machine AS exchange failed", err)
	}
	var first *client.Client
	for lease := range leases {
		if first == nil {
			first = lease.Client
		} else if first != lease.Client {
			t.Error("burst published multiple clients for one credential key")
		}
		lease.Release()
	}
	if t.Failed() || first == nil {
		t.FailNow()
	}
	lease, hit, err := service.AcquireClient(ctx, cfg, hosts[0], true)
	if err != nil || !hit {
		t.Fatal("machine TGT was not reused", err)
	}
	t.Cleanup(lease.Release)
	var expiry time.Time
	if useErr := lease.Use(ctx, func(value *client.Client) error {
		var ok bool
		expiry, ok = service.ticketCache.GetTGTExpiry(value, strings.ToUpper(domain))
		if !ok {
			return fmt.Errorf("live TGT metadata unavailable")
		}
		return nil
	}); useErr != nil {
		t.Fatal(useErr)
	}
	t.Logf("machine TGT/burst: PASS; OS=%s/%s toolchain=%s expiry=%s", runtime.GOOS, runtime.GOARCH, runtime.Version(), expiry.UTC().Format(time.RFC3339))
	spn := "ldap/" + hosts[0] + "@" + strings.ToUpper(domain)
	ticket, key, _, err := service.serviceTicket(ctx, lease, spn)
	if err != nil {
		t.Fatal("live LDAP TGS failed", err)
	}
	again, nextKey, cached, err := service.serviceTicket(ctx, lease, spn)
	if err != nil || !cached || !bytes.Equal(ticket.EncPart.Cipher, again.EncPart.Cipher) {
		t.Fatal("live TGS reuse failed", err)
	}
	for index := range key.KeyValue {
		key.KeyValue[index] = 0
	}
	for index := range nextKey.KeyValue {
		nextKey.KeyValue[index] = 0
	}
	t.Logf("TGS reuse: PASS; enctype=%d KVNO=%d", ticket.EncPart.EType, ticket.EncPart.KVNO)
	conn, err := dialLDAP(hosts[0])
	if err != nil {
		t.Fatal("live LDAP dial failed", err)
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			t.Errorf("close: %v", closeErr)
		}
	}()
	conn.SetTimeout(5 * time.Second)
	_, bindKey, _, err := service.serviceTicket(ctx, lease, spn)
	if err != nil {
		t.Fatal(err)
	}
	adapter := NewGSSAPIClient(lease.Client, ticket, bindKey, false)
	for index := range bindKey.KeyValue {
		bindKey.KeyValue[index] = 0
	}
	defer func() {
		if deleteErr := adapter.DeleteSecContext(); deleteErr != nil {
			t.Errorf("delete security context: %v", deleteErr)
		}
	}()
	if bindErr := conn.GSSAPIBindRequestWithAPOptions(adapter, &ldap.GSSAPIBindRequest{ServicePrincipalName: spn}, []int{flags.APOptionMutualRequired}); bindErr != nil {
		t.Fatal("live mutual SASL bind failed", bindErr)
	}
	search := func(base string, scope int, filter string, attrs []string) *ldap.SearchResult {
		result, searchErr := conn.Search(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 32, 5, false, filter, attrs, nil))
		if searchErr != nil {
			t.Fatal("read-only LDAP metadata search failed", searchErr)
		}
		return result
	}
	root := search("", ldap.ScopeBaseObject, "(objectClass=*)", []string{"defaultNamingContext", "rootDomainNamingContext", "domainFunctionality", "forestFunctionality", "domainControllerFunctionality", "supportedSASLMechanisms"})
	if len(root.Entries) != 1 {
		t.Fatal("RootDSE missing")
	}
	entry := root.Entries[0]
	base := entry.GetAttributeValue("defaultNamingContext")
	if base == "" {
		t.Fatal("RootDSE naming context missing")
	}
	t.Logf("LDAP mutual SASL/RootDSE: PASS; domain functionality=%s forest functionality=%s DC functionality=%s", entry.GetAttributeValue("domainFunctionality"), entry.GetAttributeValue("forestFunctionality"), entry.GetAttributeValue("domainControllerFunctionality"))
	policy := search(base, ldap.ScopeBaseObject, "(objectClass=*)", []string{"lockoutThreshold", "pwdProperties", "minPwdAge", "maxPwdAge"})
	if len(policy.Entries) == 1 {
		settings := policy.Entries[0]
		t.Logf("AD policy: lockoutThreshold=%s pwdProperties=%s minPwdAge=%s maxPwdAge=%s", settings.GetAttributeValue("lockoutThreshold"), settings.GetAttributeValue("pwdProperties"), settings.GetAttributeValue("minPwdAge"), settings.GetAttributeValue("maxPwdAge"))
	}
	var targets []string
	forestDN := entry.GetAttributeValue("rootDomainNamingContext")
	if parsed, parseDNErr := ldap.ParseDN(forestDN); parseDNErr == nil {
		var components []string
		for _, rdn := range parsed.RDNs {
			for _, attribute := range rdn.Attributes {
				if strings.EqualFold(attribute.Type, "DC") {
					components = append(components, attribute.Value)
				}
			}
		}
		if target := strings.ToLower(strings.Join(components, ".")); target != "" && target != domain {
			targets = append(targets, target)
		}
	}
	trusts := search("CN=System,"+base, ldap.ScopeSingleLevel, "(objectClass=trustedDomain)", []string{"trustPartner", "trustDirection", "trustType", "trustAttributes"})
	for _, trust := range trusts.Entries {
		if partner := strings.ToLower(trust.GetAttributeValue("trustPartner")); partner != "" && partner != domain {
			targets = append(targets, partner)
		}
	}
	crossRealm := false
	seen := map[string]bool{}
	for _, target := range targets {
		if seen[target] {
			continue
		}
		seen[target] = true
		foreign := discover(target)
		if len(foreign) == 0 {
			t.Logf("cross-realm %s: unavailable DNS, qualification pending", target)
			continue
		}
		provider.servers[target] = foreign
		qualified := false
		for index, host := range foreign {
			if index >= 2 {
				break
			}
			foreignSPN := "ldap/" + host + "@" + strings.ToUpper(target)
			foreignTicket, foreignKey, _, serviceTicketErr := service.serviceTicket(ctx, lease, foreignSPN)
			if serviceTicketErr != nil {
				t.Logf("cross-realm referral candidate %s rejected: %v", target, serviceTicketErr)
				continue
			}
			foreignAdapter := NewGSSAPIClient(lease.Client, foreignTicket, foreignKey, false)
			for index := range foreignKey.KeyValue {
				foreignKey.KeyValue[index] = 0
			}
			foreignConn, serviceTicketErr := dialLDAP(host)
			if serviceTicketErr != nil {
				if deleteErr := foreignAdapter.DeleteSecContext(); deleteErr != nil {
					t.Logf("foreign security context cleanup failed: %v", deleteErr)
				}
				t.Logf("foreign LDAP candidate rejected: %v", serviceTicketErr)
				continue
			}
			foreignConn.SetTimeout(5 * time.Second)
			serviceTicketErr = foreignConn.GSSAPIBindRequestWithAPOptions(foreignAdapter, &ldap.GSSAPIBindRequest{ServicePrincipalName: foreignSPN}, []int{flags.APOptionMutualRequired})
			if deleteErr := foreignAdapter.DeleteSecContext(); deleteErr != nil {
				t.Logf("foreign security context cleanup failed: %v", deleteErr)
			}
			if closeErr := foreignConn.Close(); closeErr != nil {
				t.Logf("foreign LDAP cleanup failed: %v", closeErr)
			}
			if serviceTicketErr != nil {
				t.Logf("foreign mutual SASL candidate rejected: %v", serviceTicketErr)
			} else {
				crossRealm = true
				qualified = true
				t.Logf("cross-realm referral/mutual LDAP SASL %s: PASS", target)
				break
			}
		}
		if !qualified {
			t.Errorf("no certificate-verified mutual LDAP candidate qualified for %s", target)
		}
	}
	if !crossRealm {
		t.Log("cross-realm: no qualified reachable target; full R0.3 remains pending")
	}
	lease.Release()
	clock.Add(int64(time.Minute))
	cache, ok := service.cache.(*MemoryClientCache)
	if !ok || cache == nil {
		t.Fatalf("expected managed client cache, got %T", service.cache)
	}
	cache.prune()
	fresh, hit, err := service.AcquireClient(ctx, cfg, hosts[0], true)
	if err != nil || hit || fresh.Client == first {
		t.Fatal("TTL retirement/reacquisition failed", err)
	}
	fresh.Release()
	if err := service.Shutdown(ctx); err != nil {
		t.Fatal("live native resource teardown failed", err)
	}
	var profile bytes.Buffer
	if err := pprof.Lookup("goroutine").WriteTo(&profile, 2); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(profile.String(), "enableAutoSessionRenewal.func") {
		t.Fatal("native renewal worker survived live service drain")
	}
	t.Log("native client/renewal-worker teardown: PASS")
	t.Log("cache expiry/reacquisition: PASS; actual AD ticket-lifetime expiry remains a separate lab gate")
	checkMITKeytabBaseline(ctx, t, hosts[0], kt, principal)
	t.Log("SPN mutations, live password/keytab rotation, wrong-password parity and Samba parity: NOT RUN (read-only authorization)")
}

const mitKinit = "/usr/bin/kinit"

func checkMITKeytabBaseline(ctx context.Context, t *testing.T, host string, source *keytab.Keytab, principal string) string {
	t.Helper()
	if !mitKinitAvailable() {
		t.Log("MIT baseline: kinit unavailable; qualification pending")
		return ""
	}
	selected, err := keytab.ParsePrincipal(principal)
	if err != nil {
		t.Fatal("MIT baseline: invalid principal")
	}
	configText, err := mitBaselineConfig(selected.Realm, host)
	if err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(t.TempDir(), "private")
	if mkdirErr := os.Mkdir(private, 0o700); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	root, err := os.OpenRoot(private)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := root.WriteFile("krb5.conf", []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeMITClientKeytab(root, source, selected); err != nil {
		t.Fatal(err)
	}
	// With -k -i and no principal argument, MIT selects the default client
	// keytab's first principal. The private keytab contains only that identity.
	command := exec.CommandContext(ctx, mitKinit, "-k", "-i")
	command.Dir = private
	command.Env = []string{
		"KRB5_CONFIG=krb5.conf",
		"KRB5CCNAME=FILE:ccache",
		"KRB5_CLIENT_KTNAME=FILE:client.keytab",
	}
	if err := command.Run(); err != nil {
		t.Fatal("MIT keytab AS baseline failed; output suppressed")
	}
	t.Log("MIT keytab AS baseline: PASS; isolated private credential cache")
	return filepath.Join(private, "ccache")
}

func mitKinitAvailable() bool {
	if runtime.GOOS == "windows" {
		return false
	}
	info, err := os.Stat(mitKinit)
	return err == nil && info != nil && info.Mode().IsRegular()
}

func writeMITClientKeytab(root *os.Root, source *keytab.Keytab, selected keytab.Principal) error {
	clientKeys := keytab.New()
	for _, entry := range source.Entries {
		if entry.Principal.Realm == selected.Realm && slices.Equal(entry.Principal.Components, selected.Components) {
			clientKeys.Entries = append(clientKeys.Entries, entry)
		}
	}
	if len(clientKeys.Entries) == 0 {
		return fmt.Errorf("MIT baseline: selected principal has no matching keys")
	}
	data, err := clientKeys.Marshal()
	defer clear(data)
	if err != nil {
		return fmt.Errorf("marshal MIT baseline client keytab: %w", err)
	}
	if err := root.WriteFile("client.keytab", data, 0o600); err != nil {
		return fmt.Errorf("write MIT baseline client keytab: %w", err)
	}
	return nil
}

func mitBaselineConfig(realm, host string) (string, error) {
	endpoint, portErr := netip.ParseAddrPort(host)
	isAddressAndPort := portErr == nil && endpoint.Addr().Zone() == ""
	if !mitConfigName(realm) || (!mitConfigName(host) && !isAddressAndPort) {
		return "", fmt.Errorf("MIT baseline: invalid realm or KDC configuration token")
	}
	return fmt.Sprintf(`[libdefaults]
 default_realm = %[1]s
 dns_lookup_kdc = false
[realms]
 %[1]s = {
 kdc = %[2]s
 }
`, realm, host), nil
}

// Only literal ASCII DNS/realm tokens may be interpolated into krb5.conf.
func mitConfigName(name string) bool {
	return name != "" && strings.IndexFunc(name, func(r rune) bool {
		isAllowed := 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || r == '-' || r == '.'
		return !isAllowed
	}) == -1
}

func TestMITKeytabBaselineLoopback(t *testing.T) {
	t.Parallel()
	if os.Getenv("ADBIND_TEST_MIT_KINIT") != "1" {
		t.Skip("set ADBIND_TEST_MIT_KINIT=1 to test an installed MIT kinit against the loopback KDC")
	}
	if !mitKinitAvailable() {
		t.Fatal("requires MIT kinit at /usr/bin/kinit")
	}
	source := keytab.New()
	for _, name := range []string{"other", "MACHINE$"} {
		if err := source.AddEntry(name, "EXAMPLE.TEST", "loopback-only", time.Unix(1, 0), 1, 18); err != nil {
			t.Fatal("create synthetic client key", err)
		}
	}
	peer := ldaptest.StartMachine(t, source, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cachePath := checkMITKeytabBaseline(ctx, t, peer.KDC, source, "MACHINE$@EXAMPLE.TEST")
	cache, err := credentials.LoadCCache(cachePath)
	if err != nil {
		t.Fatal("read synthetic credential cache", err)
	}
	t.Cleanup(func() { eraseCredentialExport(cache) })
	if cache.GetClientRealm() != "EXAMPLE.TEST" || !slices.Equal(cache.GetClientPrincipalName().NameString, []string{"MACHINE$"}) {
		t.Fatal("MIT kinit did not authenticate the selected client principal")
	}
	if peer.ASRequests.Load() == 0 {
		t.Fatal("MIT kinit did not perform an AS exchange with the loopback KDC")
	}
}

func TestMITBaselineConfigRejectsStructuralTokens(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, realm, host string }{
		{name: "realm line break", realm: "EXAMPLE.TEST\n[plugins]", host: "dc.example.test"},
		{name: "kdc line break", realm: "EXAMPLE.TEST", host: "dc.example.test\ninclude /etc/krb5.conf"},
		{name: "ipv6 zone", realm: "EXAMPLE.TEST", host: "[fe80::1%zone\ninclude /etc/krb5.conf]:88"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := mitBaselineConfig(tc.realm, tc.host); err == nil {
				t.Fatal("configuration syntax accepted as a literal token")
			}
		})
	}
}
