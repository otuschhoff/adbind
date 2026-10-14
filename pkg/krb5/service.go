package krb5

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/gokrb5/v8/client"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/keytab"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

type ServiceOptions struct {
	DebugKrb5, DebugKrb5Cache, DebugGSSAPI, DebugGSSAPISPNCandidates bool
}

type Service struct {
	mu                                           sync.Mutex
	cache                                        ClientCache
	config                                       ConfigBuilder
	ticketCache                                  TicketCache
	cacheKeys                                    map[string]string
	clientCfg                                    Config
	hasClientCfg                                 bool
	activeClient                                 *client.Client
	activeCacheKey                               string
	debugKrb5, debugCache, debugGSSAPI, debugSPN bool
	operationCtx                                 context.Context
	operationCancel                              context.CancelFunc
	kdcOverride                                  string
	ownedClients                                 []*client.Client
	ownedClose                                   sync.Once
	leases                                       map[*client.Client]*ClientLease
	credentialGeneration                         uint64
	keytabDigests                                map[string][32]byte
	closed                                       bool
}

var (
	defaultService *Service
	serviceOnce    sync.Once
)

func DefaultService() *Service {
	serviceOnce.Do(func() {
		defaultService = &Service{cache: NewMemoryClientCache(), config: NewConfigBuilder(), ticketCache: NewTicketCache(), cacheKeys: map[string]string{}}
	})
	return defaultService
}

func PrepareDefaultService(cfg Config) *Service {
	value := DefaultService()
	value.Prepare(cfg)
	return value
}

func (s *Service) Prepare(cfg Config) {
	s.Configure(ServiceOptions{cfg.DebugKrb5, cfg.DebugKrb5Cache, cfg.DebugGSSAPI, cfg.DebugGSSAPISPNCandidates})
	s.SetClientConfig(cfg)
}

func (s *Service) Configure(opts ServiceOptions) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.debugKrb5, s.debugCache, s.debugGSSAPI, s.debugSPN = opts.DebugKrb5, opts.DebugKrb5Cache, opts.DebugGSSAPI, opts.DebugGSSAPISPNCandidates
	if s.cache != nil {
		s.cache.SetDebug(opts.DebugKrb5 || opts.DebugKrb5Cache)
	}
	if s.config != nil {
		s.config.SetDebug(opts.DebugKrb5)
	}
	if s.ticketCache != nil {
		s.ticketCache.SetDebug(opts.DebugKrb5 || opts.DebugKrb5Cache)
	}
}

func (s *Service) NewAuthenticator() Authenticator {
	auth := NewAuthenticator(s.cache, s.config, s.ticketCache)
	if impl, ok := auth.(*authenticator); ok {
		impl.setService(s)
	}
	s.mu.Lock()
	auth.SetDebug(s.debugKrb5, s.debugGSSAPI, s.debugSPN)
	s.mu.Unlock()
	return auth
}

func (s *Service) GetCacheKey(principal string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if value := s.cacheKeys[strings.ToLower(strings.TrimSpace(principal))]; value != "" {
		return value
	}
	return s.config.MakeCacheKey(principal)
}

func (s *Service) SetCacheKey(principal string) string { return s.GetCacheKey(principal) }

func (s *Service) SetClientConfig(cfg Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.clientCfg
	if s.hasClientCfg && (previous.Keytab != cfg.Keytab || previous.Principal != cfg.Principal || previous.DNSDomain != cfg.DNSDomain || previous.ServiceSPN != cfg.ServiceSPN) {
		s.credentialGeneration++
		clear(s.cacheKeys)
		s.activeClient = nil
		s.cache.Clear()
	}
	s.clientCfg, s.hasClientCfg = cfg, true
}

func (s *Service) getClientConfig() (Config, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.clientCfg, s.hasClientCfg
}

func (s *Service) GetGSSAPIClient(desiredSPN string) (*gssapiClient, error) {
	if request, _ := splitSPNRealm(desiredSPN); request == "" || len(desiredSPN) > 1024 {
		return nil, fmt.Errorf("invalid service principal name")
	}
	cfg, ok := s.getClientConfig()
	if !ok {
		return nil, fmt.Errorf("Kerberos service client config not set")
	}
	lease, _, err := s.AcquireClient(s.requestContext(), cfg, "", false)
	if err != nil {
		return nil, err
	}
	ticket, key, _, err := s.serviceTicket(s.requestContext(), lease, desiredSPN)
	if err != nil {
		lease.Release()
		return nil, err
	}
	s.mu.Lock()
	debug := s.debugGSSAPI
	s.mu.Unlock()
	value := NewGSSAPIClient(lease.Client, ticket, key, debug)
	for index := range key.KeyValue {
		key.KeyValue[index] = 0
	}
	value.lease = lease
	s.setActiveClientWithCacheKey(lease.Client, lease.entry.identity)
	return value, nil
}

func (s *Service) GetOrCreateClient(cfg Config, kdcAddr string, replaceKDC bool) (*client.Client, bool, error) {
	if s.operationCtx == nil {
		return nil, false, fmt.Errorf("raw Kerberos clients require an operation-owned service; use AcquireClient")
	}
	lease, cached, err := s.AcquireClient(s.operationCtx, cfg, kdcAddr, replaceKDC)
	if err != nil {
		return nil, false, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		lease.Release()
		return nil, false, context.Canceled
	}
	if s.leases == nil {
		s.leases = map[*client.Client]*ClientLease{}
	}
	prior := s.leases[lease.Client]
	if prior == nil {
		s.leases[lease.Client] = lease
	}
	s.mu.Unlock()
	if prior != nil {
		lease.Release()
	}
	return lease.Client, cached, nil
}

func (s *Service) AcquireClient(ctx context.Context, cfg Config, kdcAddr string, replaceKDC bool) (*ClientLease, bool, error) {
	if ctx == nil {
		return nil, false, fmt.Errorf("Kerberos context is nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if cfg.Keytab == "" || cfg.Principal == "" || len(cfg.Principal) > 1024 || len(cfg.DNSDomain) > 254 {
		return nil, false, fmt.Errorf("invalid keytab or principal configuration")
	}
	cache, ok := s.cache.(*memoryClientCache)
	if !ok {
		return nil, false, fmt.Errorf("Kerberos service requires a managed client cache")
	}
	s.mu.Lock()
	readGeneration := s.credentialGeneration
	s.mu.Unlock()
	kt, err := keytabLoad(cfg.Keytab)
	if err != nil {
		return nil, false, fmt.Errorf("failed to load keytab: %w", err)
	}
	if kt == nil {
		return nil, false, fmt.Errorf("missing loaded keytab")
	}
	encoded, err := kt.Marshal()
	if err != nil {
		return nil, false, fmt.Errorf("failed to fingerprint keytab")
	}
	digest := sha256.Sum256(encoded)
	for index := range encoded {
		encoded[index] = 0
	}
	username, realm := cfg.Principal, strings.ToUpper(cfg.DNSDomain)
	if separator := strings.LastIndex(username, "@"); separator >= 0 {
		realm = strings.ToUpper(username[separator+1:])
		username = username[:separator]
	}
	if username == "" || realm == "" {
		return nil, false, fmt.Errorf("invalid Kerberos principal")
	}
	path, err := filepath.Abs(cfg.Keytab)
	if err != nil {
		return nil, false, fmt.Errorf("invalid keytab path")
	}
	generation, epoch, err := s.recordKeytab(path, digest, readGeneration)
	if err != nil {
		return nil, false, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, false, context.Canceled
	}
	krbconf := s.config.NewConfig()
	s.config.EnsureTGSOptions(krbconf)
	s.mu.Unlock()
	krbconf.LibDefaults.DefaultRealm = realm
	ensureRealmKDCs(krbconf, realm, []string{contextKDCURL}, true)
	restrictContextKDCs(krbconf)
	override := s.kdcOverride
	if override == "" {
		override = kdcAddr
	}
	cacheKey, err := fingerprintClient(clientIdentityPolicy{username, realm, strings.ToLower(cfg.DNSDomain), cfg.ServiceSPN, override, replaceKDC, digest, generation, krbconf})
	if err != nil {
		return nil, false, err
	}
	lease, cached, err := cache.acquireEpoch(ctx, cacheKey, epoch, func(work context.Context) (*client.Client, *clientControl, error) {
		transport := &leasedKDCTransport{ctx: work, override: override, homeRealm: realm}
		login := client.NewWithKeytab(username, realm, kt, krbconf, client.DisablePAReqEncPARep(true), client.KKDCPClient(&http.Client{Transport: transport}))
		defer login.Destroy()
		if err := login.AffirmLogin(); err != nil {
			return nil, nil, err
		}
		snapshot, err := login.CCache()
		if err != nil {
			return nil, nil, fmt.Errorf("authenticated Kerberos snapshot unavailable")
		}
		value, err := client.NewFromCCache(snapshot, krbconf, client.DisablePAReqEncPARep(true), client.KKDCPClient(&http.Client{Transport: transport}))
		if err != nil {
			if value != nil {
				value.Destroy()
			}
			eraseCredentialExport(snapshot)
			return nil, nil, fmt.Errorf("authenticated Kerberos snapshot invalid")
		}
		var expiry time.Time
		for _, credential := range snapshot.GetEntries() {
			if len(credential.Server.PrincipalName.NameString) > 0 && credential.Server.PrincipalName.NameString[0] == "krbtgt" && (expiry.IsZero() || credential.EndTime.Before(expiry)) {
				expiry = credential.EndTime
			}
		}
		transport.clearContext()
		return value, &clientControl{transport: transport, snapshot: snapshot, expires: expiry}, nil
	})
	if err == nil {
		s.mu.Lock()
		if s.closed || s.credentialGeneration != generation {
			s.mu.Unlock()
			lease.Release()
			return nil, false, context.Canceled
		}
		if s.cacheKeys == nil {
			s.cacheKeys = map[string]string{}
		}
		if len(s.cacheKeys) >= 16 {
			clear(s.cacheKeys)
		}
		s.cacheKeys[strings.ToLower(strings.TrimSpace(cfg.Principal))] = cacheKey
		s.mu.Unlock()
	}
	return lease, cached, err
}

func (s *Service) recordKeytab(path string, digest [32]byte, readGeneration uint64) (uint64, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || readGeneration != s.credentialGeneration {
		return 0, 0, context.Canceled
	}
	if s.keytabDigests == nil {
		s.keytabDigests = map[string][32]byte{}
	}
	if previous, ok := s.keytabDigests[path]; ok && previous != digest {
		s.credentialGeneration++
		clear(s.cacheKeys)
		s.activeClient = nil
		s.cache.Clear()
	}
	if _, known := s.keytabDigests[path]; !known && len(s.keytabDigests) >= 16 {
		clear(s.keytabDigests)
		s.credentialGeneration++
		clear(s.cacheKeys)
		s.activeClient = nil
		s.cache.Clear()
	}
	s.keytabDigests[path] = digest
	cache := s.cache.(*memoryClientCache)
	cache.mu.Lock()
	epoch := cache.generation
	cache.mu.Unlock()
	return s.credentialGeneration, epoch, nil
}

func (s *Service) EnsureLogin(value *client.Client, cacheKey, principal, realm, kdcAddr string, fromCache bool) (*client.Client, error) {
	lease, err := s.borrowClient(value)
	if err != nil {
		return nil, err
	}
	defer lease.Release()
	if err := lease.Use(s.requestContext(), func(value *client.Client) error { return value.AffirmLogin() }); err != nil {
		return nil, err
	}
	s.setActiveClientWithCacheKey(value, lease.entry.identity)
	return value, nil
}

func (s *Service) requestContext() context.Context {
	if s.operationCtx != nil {
		return s.operationCtx
	}
	return context.Background()
}

func (s *Service) borrowClient(value *client.Client) (*ClientLease, error) {
	cache, ok := s.cache.(*memoryClientCache)
	if !ok || value == nil {
		return nil, fmt.Errorf("Kerberos client unavailable")
	}
	return cache.borrowExisting(value)
}

func (s *Service) GetServiceTicket(spn string) (messages.Ticket, types.EncryptionKey, bool, error) {
	lease, err := s.borrowClient(s.getActiveClient())
	if err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, false, err
	}
	defer lease.Release()
	return s.serviceTicket(s.requestContext(), lease, spn)
}

func (s *Service) serviceTicket(ctx context.Context, lease *ClientLease, spn string) (messages.Ticket, types.EncryptionKey, bool, error) {
	stats.IncKRB()
	request, explicitRealm := splitSPNRealm(spn)
	if request == "" || len(spn) > 1024 {
		return messages.Ticket{}, types.EncryptionKey{}, false, fmt.Errorf("invalid service principal name")
	}
	var ticket messages.Ticket
	var key types.EncryptionKey
	var cached bool
	err := lease.Use(ctx, func(value *client.Client) error {
		routingRealm := realmForSPN(value, spn)
		identity := request + "@" + routingRealm
		if !lease.entry.spns[identity] && len(lease.entry.spns) >= 64 {
			return fmt.Errorf("Kerberos service ticket capacity exhausted")
		}
		lease.entry.spns[identity] = true
		ensureRealmKDCs(value.Config, routingRealm, []string{contextKDCURL}, true)
		if explicitRealm != "" {
			if value.Config.DomainRealm == nil {
				value.Config.DomainRealm = make(krbconfig.DomainRealm)
			}
			parts := strings.Split(request, "/")
			if len(parts) > 1 {
				value.Config.DomainRealm[strings.ToLower(parts[1])] = routingRealm
			}
		}
		ticket, key, cached = value.GetCachedTicket(request)
		if cached && explicitRealm != "" && !strings.EqualFold(ticket.Realm, explicitRealm) {
			return fmt.Errorf("cached Kerberos ticket realm mismatch")
		}
		if cached {
			stats.IncKRBCacheHit()
		} else {
			stats.IncKRBCacheMiss()
			var err error
			ticket, key, err = value.GetServiceTicket(request)
			if err != nil {
				return err
			}
			if explicitRealm != "" && !strings.EqualFold(ticket.Realm, explicitRealm) {
				return fmt.Errorf("Kerberos ticket realm mismatch")
			}
		}
		encoded, err := ticket.Marshal()
		if err != nil {
			return fmt.Errorf("invalid Kerberos service ticket")
		}
		var copied messages.Ticket
		if err := copied.Unmarshal(encoded); err != nil {
			return fmt.Errorf("invalid Kerberos service ticket")
		}
		ticket = copied
		key.KeyValue = append([]byte(nil), key.KeyValue...)
		return nil
	})
	if err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, false, err
	}
	return ticket, key, cached, nil
}

func splitSPNRealm(spn string) (string, string) {
	spn = strings.TrimSpace(spn)
	if index := strings.LastIndex(spn, "@"); index >= 0 {
		return strings.TrimSpace(spn[:index]), strings.ToUpper(strings.TrimSpace(spn[index+1:]))
	}
	return spn, ""
}

func (s *Service) setActiveClient(value *client.Client) { s.setActiveClientWithCacheKey(value, "") }
func (s *Service) setActiveClientWithCacheKey(value *client.Client, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.activeClient = value
	s.activeCacheKey = key
}
func (s *Service) getActiveClient() *client.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeClient
}
func (s *Service) getActiveCacheKey() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeCacheKey
}

func (s *Service) GetExpiry(spn string) (time.Time, bool) {
	lease, err := s.borrowClient(s.getActiveClient())
	if err != nil {
		return time.Time{}, false
	}
	defer lease.Release()
	var expiry time.Time
	var found bool
	err = lease.Use(s.requestContext(), func(value *client.Client) error {
		expiry, found = s.ticketCache.GetTicketExpiry(value, spn)
		return nil
	})
	return expiry, found && err == nil
}

func (s *Service) kdcCandidatesForRealm(realm, kdcAddr string) []string {
	var candidates []string
	seen := map[string]bool{}
	add := func(host string) {
		normalized := normalizeKDCAddress(host)
		if normalized != "" && !seen[normalized] {
			seen[normalized] = true
			candidates = append(candidates, normalized)
		}
	}
	add(kdcAddr)
	if domain := strings.ToLower(strings.TrimSuffix(realm, ".")); domain != "" {
		for _, host := range krbServersForDomain(domain) {
			add(host)
		}
	}
	return candidates
}

func normalizeKDCAddress(kdc string) string {
	kdc = strings.TrimSpace(kdc)
	if kdc == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(kdc); err == nil {
		return kdc
	}
	return net.JoinHostPort(strings.Trim(kdc, "[]"), "88")
}

func (s *Service) EnsureRealmKDC(realm, kdcAddr string, replace bool) {
	if realm == "" || kdcAddr == "" {
		return
	}
	lease, err := s.borrowClient(s.getActiveClient())
	if err != nil {
		return
	}
	defer lease.Release()
	_ = lease.Use(s.requestContext(), func(value *client.Client) error {
		if len(value.Config.Realms) >= 64 {
			return fmt.Errorf("Kerberos realm capacity exhausted")
		}
		ensureRealmKDCs(value.Config, realm, []string{contextKDCURL}, true)
		return nil
	})
}

func (s *Service) EnsureRealmKDCsFromDomain(realm string, replace bool) int {
	if realm == "" {
		return 0
	}
	lease, err := s.borrowClient(s.getActiveClient())
	if err != nil {
		return 0
	}
	defer lease.Release()
	if err := lease.Use(s.requestContext(), func(value *client.Client) error {
		if len(value.Config.Realms) >= 64 {
			return fmt.Errorf("Kerberos realm capacity exhausted")
		}
		ensureRealmKDCs(value.Config, realm, []string{contextKDCURL}, true)
		return nil
	}); err != nil {
		return 0
	}
	return 1
}

func ensureRealmKDCs(cfg *krbconfig.Config, realm string, kdcs []string, replace bool) {
	if cfg == nil || realm == "" || len(kdcs) == 0 {
		return
	}
	upper := strings.ToUpper(realm)
	for index := range cfg.Realms {
		if !strings.EqualFold(cfg.Realms[index].Realm, upper) {
			continue
		}
		if replace {
			cfg.Realms[index].KDC = append([]string(nil), kdcs...)
			return
		}
		for _, kdc := range kdcs {
			exists := false
			for _, existing := range cfg.Realms[index].KDC {
				if existing == kdc {
					exists = true
					break
				}
			}
			if !exists {
				cfg.Realms[index].KDC = append(cfg.Realms[index].KDC, kdc)
			}
		}
		return
	}
	cfg.Realms = append(cfg.Realms, krbconfig.Realm{Realm: upper, KDC: append([]string(nil), kdcs...)})
}

func realmForSPN(value *client.Client, spn string) string {
	if _, realm := splitSPNRealm(spn); realm != "" {
		return realm
	}
	if value != nil && value.Config != nil {
		return strings.ToUpper(value.Config.LibDefaults.DefaultRealm)
	}
	return ""
}

var keytabLoad = func(path string) (*keytab.Keytab, error) { return keytab.Load(path) }

type clientIdentityPolicy struct {
	Principal, Realm, Domain, SPN, KDC string
	Replace                            bool
	Keytab                             [32]byte
	Generation                         uint64
	Policy                             *krbconfig.Config
}

func fingerprintClient(policy clientIdentityPolicy) (string, error) {
	encoded, err := json.Marshal(policy)
	if err != nil {
		return "", fmt.Errorf("invalid Kerberos client policy")
	}
	return fmt.Sprintf("%x", sha256.Sum256(encoded)), nil
}
