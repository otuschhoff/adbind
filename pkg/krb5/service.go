package krb5

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	credential "github.com/otuschhoff/adbind/ad/compat/credential"
	keytabcompat "github.com/otuschhoff/adbind/ad/compat/keytab"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/gokrb5/v8/client"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

// ServiceOptions controls diagnostic output from Kerberos service operations.
type ServiceOptions struct {
	DebugKrb5, DebugKrb5Cache, DebugGSSAPI, DebugGSSAPISPNCandidates bool
}

// Service owns Kerberos configuration, client caching, and ticket operations.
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

var processDefaults = struct {
	serviceOnce  sync.Once
	service      Service
	providers    providerRegistry
	proxyRunning atomic.Bool
}{
	providers: providerRegistry{
		topology:  defaultTopologyProvider{},
		discovery: defaultDiscoveryProvider{},
	},
}

// DefaultService returns the process-wide Kerberos service.
func DefaultService() *Service {
	processDefaults.serviceOnce.Do(func() {
		processDefaults.service.cache = NewMemoryClientCache()
		processDefaults.service.config = NewConfigBuilder()
		processDefaults.service.ticketCache = NewTicketCache()
		processDefaults.service.cacheKeys = make(map[string]string)
	})
	return &processDefaults.service
}

// PrepareDefaultService configures and returns the process-wide service.
func PrepareDefaultService(cfg Config) *Service {
	value := DefaultService()
	value.Prepare(cfg)
	return value
}

// Prepare applies client identity and diagnostic configuration to the service.
func (s *Service) Prepare(cfg Config) {
	s.Configure(ServiceOptions{cfg.DebugKrb5, cfg.DebugKrb5Cache, cfg.DebugGSSAPI, cfg.DebugGSSAPISPNCandidates})
	s.SetClientConfig(cfg)
}

// Configure applies diagnostic options to the service and its caches.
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

// NewAuthenticator creates an authenticator bound to this service.
func (s *Service) NewAuthenticator() *GSSAPIAuthenticator {
	auth := NewAuthenticator(s.cache, s.config, s.ticketCache)
	auth.setService(s)
	s.mu.Lock()
	auth.SetDebug(s.debugKrb5, s.debugGSSAPI, s.debugSPN)
	s.mu.Unlock()
	return auth
}

// GetCacheKey returns the stable cache key for principal.
func (s *Service) GetCacheKey(principal string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if value := s.cacheKeys[strings.ToLower(strings.TrimSpace(principal))]; value != "" {
		return value
	}
	return s.config.MakeCacheKey(principal)
}

// SetCacheKey returns the retained cache key for principal.
func (s *Service) SetCacheKey(principal string) string { return s.GetCacheKey(principal) }

// SetClientConfig records the identity used for future client acquisitions.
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

// GetGSSAPIClient acquires a GSSAPI client for desiredSPN.
func (s *Service) GetGSSAPIClient(desiredSPN string) (*gssapiClient, error) {
	return s.GetGSSAPIClientContext(s.requestContext(), desiredSPN)
}

// GetGSSAPIClientContext acquires a GSSAPI client for desiredSPN within ctx.
func (s *Service) GetGSSAPIClientContext(ctx context.Context, desiredSPN string) (*gssapiClient, error) {
	if request, _ := splitSPNRealm(desiredSPN); request == "" || len(desiredSPN) > 1024 {
		return nil, fmt.Errorf("invalid service principal name")
	}
	cfg, ok := s.getClientConfig()
	if !ok {
		return nil, fmt.Errorf("kerberos service client config not set")
	}
	lease, _, err := s.AcquireClient(ctx, cfg, "", false)
	if err != nil {
		return nil, err
	}
	ticket, key, _, err := s.serviceTicket(ctx, lease, desiredSPN)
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
	value.AttachLease(lease)
	s.setActiveClientWithCacheKey(lease.Client, lease.Identity())
	return value, nil
}

// GetOrCreateClient borrows or creates a raw client owned by the service.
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

// AcquireClient returns a bounded lease for a configured Kerberos client.
func (s *Service) AcquireClient(ctx context.Context, cfg Config, kdcAddr string, replaceKDC bool) (*ClientLease, bool, error) {
	if ctx == nil {
		return nil, false, fmt.Errorf("kerberos context is nil")
	}
	ctx, finish := s.operationContext(ctx)
	defer finish()
	if err := ctx.Err(); err != nil {
		return nil, false, fmt.Errorf("acquire Kerberos client: %w", err)
	}
	if cfg.Keytab == "" || cfg.Principal == "" || len(cfg.Principal) > 1024 || len(cfg.DNSDomain) > 254 {
		return nil, false, fmt.Errorf("invalid keytab or principal configuration")
	}
	cache, ok := s.cache.(*MemoryClientCache)
	if !ok {
		return nil, false, fmt.Errorf("kerberos service requires a managed client cache")
	}
	s.mu.Lock()
	readGeneration := s.credentialGeneration
	s.mu.Unlock()
	digest, err := clientKeytabDigest(cfg.Keytab)
	if err != nil {
		return nil, false, err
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
	ensureRealmKDCs(krbconf, realm, []string{contextKDCURL})
	restrictContextKDCs(krbconf)
	override := cmp.Or(s.kdcOverride, kdcAddr)
	cacheKey, err := fingerprintClient(clientIdentityPolicy{username, realm, strings.ToLower(cfg.DNSDomain), cfg.ServiceSPN, override, replaceKDC, digest, generation, krbconf})
	if err != nil {
		return nil, false, err
	}
	lease, cached, err := cache.acquireEpoch(ctx, cacheKey, epoch, func(work context.Context) (*client.Client, *clientControl, error) {
		return authenticateCachedClient(work, cfg.Keytab, username, realm, override, digest, krbconf)
	})
	if err != nil {
		return lease, cached, err
	}
	if !s.publishClientCacheKey(cfg.Principal, cacheKey, generation) {
		lease.Release()
		return nil, false, context.Canceled
	}
	return lease, cached, nil
}

func clientKeytabDigest(path string) ([32]byte, error) {
	kt, err := keytabcompat.Load(path)
	if err != nil {
		return [32]byte{}, fmt.Errorf("failed to load keytab: %w", err)
	}
	if kt == nil {
		return [32]byte{}, fmt.Errorf("missing loaded keytab")
	}
	defer keytabcompat.Erase(kt)
	encoded, err := kt.Marshal()
	if err != nil {
		return [32]byte{}, fmt.Errorf("failed to fingerprint keytab")
	}
	digest := sha256.Sum256(encoded)
	clear(encoded)
	return digest, nil
}

func authenticateCachedClient(ctx context.Context, path, username, realm, override string, digest [32]byte, krbconf *krbconfig.Config) (*client.Client, *clientControl, error) {
	ownedKeytab, err := keytabcompat.Load(path)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load owned keytab: %w", err)
	}
	defer keytabcompat.Erase(ownedKeytab)
	body, err := ownedKeytab.Marshal()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to fingerprint owned keytab: %w", err)
	}
	actual := sha256.Sum256(body)
	clear(body)
	if actual != digest {
		return nil, nil, fmt.Errorf("keytab replaced during client creation: %w", context.Canceled)
	}
	transport := &leasedKDCTransport{ctx: ctx, override: override, homeRealm: realm}
	value, control, authErr := credential.Authenticate(username, realm, ownedKeytab, krbconf, transport)
	if authErr != nil {
		authErr = fmt.Errorf("authenticate managed Kerberos client: %w", authErr)
	}
	if control == nil {
		return value, nil, authErr
	}
	return value, &clientControl{transport: control.Transport, snapshot: control.Snapshot, expires: control.Expires}, authErr
}

func (s *Service) publishClientCacheKey(principal, cacheKey string, generation uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.credentialGeneration != generation {
		return false
	}
	if s.cacheKeys == nil {
		s.cacheKeys = map[string]string{}
	}
	if len(s.cacheKeys) >= 16 {
		clear(s.cacheKeys)
	}
	s.cacheKeys[strings.ToLower(strings.TrimSpace(principal))] = cacheKey
	return true
}

func (s *Service) recordKeytab(path string, digest [32]byte, readGeneration uint64) (uint64, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || readGeneration != s.credentialGeneration {
		return 0, 0, context.Canceled
	}
	cache, ok := s.cache.(*MemoryClientCache)
	if !ok || cache == nil {
		return 0, 0, fmt.Errorf("kerberos service requires a managed client cache")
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
	epoch := cache.Epoch()
	return s.credentialGeneration, epoch, nil
}

// EnsureLogin affirms login for a borrowed managed client.
func (s *Service) EnsureLogin(value *client.Client, _, _, _, _ string, _ bool) (*client.Client, error) {
	lease, err := s.borrowClient(value)
	if err != nil {
		return nil, err
	}
	defer lease.Release()
	if err := lease.Use(s.requestContext(), func(value *client.Client) error { return value.AffirmLogin() }); err != nil {
		return nil, fmt.Errorf("affirm managed Kerberos login: %w", err)
	}
	s.setActiveClientWithCacheKey(value, lease.Identity())
	return value, nil
}

func (s *Service) requestContext() context.Context {
	if s.operationCtx != nil {
		return s.operationCtx
	}
	return context.Background()
}

func (s *Service) operationContext(ctx context.Context) (context.Context, func()) {
	if s.operationCtx == nil {
		return ctx, func() {}
	}
	work, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	stop := context.AfterFunc(s.operationCtx, func() {
		defer close(done)
		cancel()
	})
	if s.operationCtx.Err() != nil {
		cancel()
	}
	return work, func() {
		if !stop() {
			<-done
		}
		cancel()
	}
}

func (s *Service) borrowClient(value *client.Client) (*ClientLease, error) {
	cache, ok := s.cache.(*MemoryClientCache)
	if !ok || value == nil {
		return nil, fmt.Errorf("kerberos client unavailable")
	}
	return cache.borrowExisting(value)
}

// GetServiceTicket acquires a ticket for spn using the active client.
func (s *Service) GetServiceTicket(spn string) (messages.Ticket, types.EncryptionKey, bool, error) {
	return s.GetServiceTicketContext(s.requestContext(), spn)
}

// GetServiceTicketContext acquires a ticket for spn within ctx.
func (s *Service) GetServiceTicketContext(ctx context.Context, spn string) (messages.Ticket, types.EncryptionKey, bool, error) {
	lease, err := s.borrowClient(s.getActiveClient())
	if err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, false, err
	}
	defer lease.Release()
	return s.serviceTicket(ctx, lease, spn)
}

func (s *Service) serviceTicket(ctx context.Context, lease *ClientLease, spn string) (messages.Ticket, types.EncryptionKey, bool, error) {
	if ctx == nil {
		return messages.Ticket{}, types.EncryptionKey{}, false, fmt.Errorf("kerberos context is nil")
	}
	ctx, finish := s.operationContext(ctx)
	defer finish()
	metrics := s.metrics()
	metrics.IncKRB()
	ticket, key, cached, err := credential.ServiceTicketObserved(ctx, lease, spn, func(cached bool) {
		if cached {
			metrics.IncKRBCacheHit()
		} else {
			metrics.IncKRBCacheMiss()
		}
	})
	if err != nil {
		return ticket, key, cached, fmt.Errorf("select Kerberos service ticket: %w", err)
	}
	return ticket, key, cached, nil
}

func (s *Service) metrics() *stats.Collector {
	cfg, _ := s.getClientConfig()
	return cfg.Metrics
}

func splitSPNRealm(spn string) (string, string) {
	return credential.SplitSPNRealm(spn)
}

func (s *Service) setActiveClientWithCacheKey(value *client.Client, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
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

// GetExpiry returns the active client's valid ticket expiry for spn.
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

// EnsureRealmKDC configures the active client for a realm's proxy endpoint.
func (s *Service) EnsureRealmKDC(realm, kdcAddr string, _ bool) {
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
			return fmt.Errorf("kerberos realm capacity exhausted")
		}
		ensureRealmKDCs(value.Config, realm, []string{contextKDCURL})
		return nil
	})
}

// EnsureRealmKDCsFromDomain configures the active client using discovered KDCs.
func (s *Service) EnsureRealmKDCsFromDomain(realm string, _ bool) int {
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
			return fmt.Errorf("kerberos realm capacity exhausted")
		}
		ensureRealmKDCs(value.Config, realm, []string{contextKDCURL})
		return nil
	}); err != nil {
		return 0
	}
	return 1
}

func ensureRealmKDCs(cfg *krbconfig.Config, realm string, kdcs []string) {
	credential.EnsureRealmKDCs(cfg, realm, kdcs, true)
}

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
