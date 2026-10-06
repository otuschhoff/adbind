package krb5

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/gokrb5/v8/client"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/keytab"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
	"golang.org/x/sync/singleflight"
)

type clientTemplate struct {
	principal string
	keytab    string
	realm     string
}

// ServiceOptions configures the singleton Kerberos service behavior.
type ServiceOptions struct {
	DebugKrb5                bool
	DebugKrb5Cache           bool
	DebugGSSAPI              bool
	DebugGSSAPISPNCandidates bool
}

// Service provides a singleton Kerberos service with centralized caching.
type Service struct {
	mu              sync.Mutex
	cache           ClientCache
	config          ConfigBuilder
	ticketCache     TicketCache
	cacheKeys       map[string]string
	clientCfg       Config
	hasClientCfg    bool
	activeClient    *client.Client
	activeCacheKey  string
	debugKrb5       bool
	debugCache      bool
	debugGSSAPI     bool
	debugSPN        bool
	loginGroup      singleflight.Group
	ticketGroup     singleflight.Group
	templates       map[string]clientTemplate
	realmTpl        map[string]clientTemplate
	operationCtx    context.Context
	operationCancel context.CancelFunc
	kdcOverride     string
	ownedClients    []*client.Client
	ownedClose      sync.Once
}

var (
	defaultService *Service
	serviceOnce    sync.Once
)

// DefaultService returns the singleton Kerberos service instance.
func DefaultService() *Service {
	serviceOnce.Do(func() {
		defaultService = &Service{
			cache:       NewMemoryClientCache(),
			config:      NewConfigBuilder(),
			ticketCache: NewTicketCache(),
			cacheKeys:   make(map[string]string),
			templates:   make(map[string]clientTemplate),
			realmTpl:    make(map[string]clientTemplate),
		}
	})
	return defaultService
}

// PrepareDefaultService configures the singleton Kerberos service from a client config.
// It centralizes external setup so callers do not directly mutate service internals.
func PrepareDefaultService(cfg Config) *Service {
	service := DefaultService()
	service.Prepare(cfg)
	return service
}

// Prepare configures service debug options and stores the client config in one step.
func (s *Service) Prepare(cfg Config) {
	s.Configure(ServiceOptions{
		DebugKrb5:                cfg.DebugKrb5,
		DebugKrb5Cache:           cfg.DebugKrb5Cache,
		DebugGSSAPI:              cfg.DebugGSSAPI,
		DebugGSSAPISPNCandidates: cfg.DebugGSSAPISPNCandidates,
	})
	s.SetClientConfig(cfg)
}

// Configure updates the singleton service settings and debug flags.
func (s *Service) Configure(opts ServiceOptions) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.debugKrb5 = opts.DebugKrb5
	s.debugCache = opts.DebugKrb5Cache
	s.debugGSSAPI = opts.DebugGSSAPI
	s.debugSPN = opts.DebugGSSAPISPNCandidates
	cacheDebug := opts.DebugKrb5 || opts.DebugKrb5Cache

	if s.cache != nil {
		s.cache.SetDebug(cacheDebug)
	}
	if s.config != nil {
		s.config.SetDebug(opts.DebugKrb5)
	}
	if s.ticketCache != nil {
		s.ticketCache.SetDebug(cacheDebug)
	}
}

// NewAuthenticator returns an authenticator wired to the singleton caches.
func (s *Service) NewAuthenticator() Authenticator {
	auth := NewAuthenticator(s.cache, s.config, s.ticketCache)
	if impl, ok := auth.(*authenticator); ok {
		impl.setService(s)
	}
	auth.SetDebug(s.debugKrb5, s.debugGSSAPI, s.debugSPN)
	return auth
}

// GetCacheKey returns the current cache key for a principal.
// This acts as a getter; key material is set via SetCacheKey on successful/valid AS state.
func (s *Service) GetCacheKey(principal string) string {
	normalized := strings.ToLower(strings.TrimSpace(principal))
	if normalized == "" {
		return s.config.MakeCacheKey(principal)
	}

	s.mu.Lock()
	if key, ok := s.cacheKeys[normalized]; ok {
		s.mu.Unlock()
		return key
	}
	s.mu.Unlock()

	// Fallback deterministic key when setter has not been hit yet.
	return s.config.MakeCacheKey(principal)
}

// SetCacheKey stores/refreshes the cache key for a principal.
func (s *Service) SetCacheKey(principal string) string {
	normalized := strings.ToLower(strings.TrimSpace(principal))
	key := s.config.MakeCacheKey(principal)
	if normalized == "" {
		return key
	}

	s.mu.Lock()
	if s.cacheKeys == nil {
		s.cacheKeys = make(map[string]string)
	}
	s.cacheKeys[normalized] = key
	s.mu.Unlock()
	return key
}

// SetClientConfig stores the default Kerberos client configuration used by singleton helpers.
func (s *Service) SetClientConfig(cfg Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clientCfg = cfg
	s.hasClientCfg = true
}

func (s *Service) getClientConfig() (Config, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasClientCfg {
		return Config{}, false
	}
	return s.clientCfg, true
}

// GetGSSAPIClient returns a GSSAPI client for the desired SPN using singleton-managed client/cache logic.
func (s *Service) GetGSSAPIClient(desiredSPN string) (*gssapiClient, error) {
	desiredSPN = strings.TrimSpace(desiredSPN)
	if desiredSPN == "" {
		return nil, fmt.Errorf("service principal name is empty")
	}

	cfg, ok := s.getClientConfig()
	if !ok {
		return nil, fmt.Errorf("kerberos service client config not set")
	}
	if cfg.Keytab == "" || cfg.Principal == "" {
		return nil, fmt.Errorf("missing keytab or principal in kerberos service client config")
	}

	realm := strings.ToUpper(cfg.DNSDomain)
	principalRealm := ""
	if idx := strings.Index(cfg.Principal, "@"); idx != -1 {
		principalRealm = cfg.Principal[idx+1:]
	}
	if principalRealm == "" {
		principalRealm = realm
	}

	krbClient, fromCache, err := s.GetOrCreateClient(cfg, "", false)
	if err != nil {
		return nil, err
	}

	cacheKey := s.GetCacheKey(cfg.Principal)
	krbClient, err = s.EnsureLogin(krbClient, cacheKey, cfg.Principal, principalRealm, "", fromCache)
	if err != nil {
		return nil, err
	}

	s.setActiveClientWithCacheKey(krbClient, cacheKey)
	ticket, ekey, _, err := s.GetServiceTicket(desiredSPN)
	if err != nil {
		return nil, err
	}

	return NewGSSAPIClient(krbClient, ticket, ekey, s.debugGSSAPI), nil
}

// GetOrCreateClient returns a cached Kerberos client or creates a new one.
// If replaceKDC is true, the KDC list for the realm is replaced with kdcAddr.
func (s *Service) GetOrCreateClient(cfg Config, kdcAddr string, replaceKDC bool) (*client.Client, bool, error) {
	if s.operationCtx != nil {
		if err := s.operationCtx.Err(); err != nil {
			return nil, false, err
		}
	}
	if cfg.Keytab == "" || cfg.Principal == "" {
		return nil, false, fmt.Errorf("missing keytab or principal")
	}

	realm := strings.ToUpper(cfg.DNSDomain)
	username := cfg.Principal
	principalRealm := ""
	if idx := strings.Index(cfg.Principal, "@"); idx != -1 {
		username = cfg.Principal[:idx]
		principalRealm = cfg.Principal[idx+1:]
	}
	if principalRealm == "" {
		principalRealm = realm
	}
	if realm == "" {
		realm = principalRealm
	}

	kt, err := keytabLoad(cfg.Keytab)
	if err != nil {
		return nil, false, fmt.Errorf("failed to load keytab: %v", err)
	}

	cacheKey := s.GetCacheKey(cfg.Principal)
	template := clientTemplate{principal: cfg.Principal, keytab: cfg.Keytab, realm: strings.ToUpper(principalRealm)}
	s.mu.Lock()
	if s.templates == nil {
		s.templates = make(map[string]clientTemplate)
	}
	if s.realmTpl == nil {
		s.realmTpl = make(map[string]clientTemplate)
	}
	s.templates[cacheKey] = template
	s.realmTpl[template.realm] = template
	s.mu.Unlock()

	krbClient, fromCache, err := s.cache.GetOrCreate(cacheKey, func() (*client.Client, error) {
		krb5conf := s.config.NewConfig()
		krb5conf.LibDefaults.DNSLookupKDC = false
		krb5conf.LibDefaults.DefaultRealm = realm
		if s.operationCtx != nil {
			ensureRealmKDCs(krb5conf, principalRealm, []string{contextKDCURL}, true)
			restrictContextKDCs(krb5conf)
			s.config.EnsureTGSOptions(krb5conf)
			owned := client.NewWithKeytab(username, principalRealm, kt, krb5conf, client.DisablePAFXFAST(true), client.KKDCPClient(&http.Client{Transport: contextKDCTransport{s.operationCtx, s.kdcOverride}}))
			s.mu.Lock()
			if err := s.operationCtx.Err(); err != nil {
				s.mu.Unlock()
				owned.Destroy()
				return nil, err
			}
			s.ownedClients = append(s.ownedClients, owned)
			s.mu.Unlock()
			return owned, nil
		}
		if kdcAddr != "" {
			ensureRealmKDCs(krb5conf, principalRealm, []string{kdcAddr}, replaceKDC)
		}
		s.config.EnsureTGSOptions(krb5conf)
		if s.debugKrb5 {
			logging.Info("[KRB5] Debug logging enabled")
		}
		return client.NewWithKeytab(username, principalRealm, kt, krb5conf,
			client.DisablePAFXFAST(true),
		), nil
	})
	if err != nil {
		return nil, false, err
	}

	if fromCache && kdcAddr != "" && s.operationCtx == nil {
		ensureRealmKDCs(krbClient.Config, principalRealm, []string{kdcAddr}, replaceKDC)
	}

	return krbClient, fromCache, nil
}

// EnsureLogin ensures the client has a valid TGT, performing an AS exchange if needed.
// Returns the active logged-in client (which may be a replacement selected from parallel KDC attempts).
func (s *Service) EnsureLogin(krbClient *client.Client, cacheKey, principal, realm, kdcAddr string, fromCache bool) (*client.Client, error) {
	if s.operationCtx != nil {
		if err := s.operationCtx.Err(); err != nil {
			return nil, err
		}
		if err := krbClient.AffirmLogin(); err != nil {
			return nil, err
		}
		s.setActiveClientWithCacheKey(krbClient, cacheKey)
		return krbClient, nil
	}
	if krbClient == nil {
		return nil, fmt.Errorf("kerberos client is nil")
	}

	if fromCache {
		if expiry, ok := s.ticketCache.GetTGTExpiry(krbClient, realm); ok {
			if time.Now().UTC().Before(expiry) {
				s.setActiveClientWithCacheKey(krbClient, cacheKey)
				s.SetCacheKey(principal)
				if s.debugKrb5 {
					logging.Infof("[KRB5] Using cached TGT for realm %s (expires: %s)", realm, s.ticketCache.FormatExpiry(expiry))
				}
				return krbClient, nil
			}
		}
	}

	if cacheKey == "" {
		cacheKey = s.GetCacheKey(principal)
	}

	result, err, shared := s.loginGroup.Do(cacheKey, func() (interface{}, error) {
		template, ok := s.templateForCacheKey(cacheKey)
		candidates := s.kdcCandidatesForRealm(realm, kdcAddr)

		if ok && len(candidates) > 0 {
			type loginResult struct {
				client   *client.Client
				err      error
				kdc      string
				duration time.Duration
			}

			raceStart := time.Now()
			resultCh := make(chan loginResult, len(candidates))
			for _, candidate := range candidates {
				candidate := candidate
				go func() {
					attemptStart := time.Now()
					attemptClient, cErr := s.newClientForKDC(template, candidate)
					if cErr != nil {
						resultCh <- loginResult{err: cErr, kdc: candidate, duration: time.Since(attemptStart)}
						return
					}
					if s.debugKrb5 {
						logging.Infof("[KRB5] AS-REQ principal=%s realm=%s kdc=%s", principal, realm, candidate)
					}
					lErr := attemptClient.AffirmLogin()
					resultCh <- loginResult{client: attemptClient, err: lErr, kdc: candidate, duration: time.Since(attemptStart)}
				}()
			}

			var lastErr error
			for i := 0; i < len(candidates); i++ {
				res := <-resultCh
				if s.debugKrb5 {
					if res.err != nil {
						logging.Infof("[KRB5] AS-RACE attempt kdc=%s duration=%s result=failed err=%v", res.kdc, res.duration, res.err)
					} else {
						logging.Infof("[KRB5] AS-RACE attempt kdc=%s duration=%s result=success", res.kdc, res.duration)
					}
				}
				if res.err == nil && res.client != nil {
					winner := res.client
					s.setCachedClient(cacheKey, res.client)
					s.setActiveClientWithCacheKey(res.client, cacheKey)
					s.SetCacheKey(principal)
					if s.debugKrb5 {
						expiry, _ := s.ticketCache.GetTGTExpiry(res.client, realm)
						logging.Infof("[KRB5] AS-REP principal=%s realm=%s kdc=%s (expires: %s)",
							principal, realm, res.kdc, s.ticketCache.FormatExpiry(expiry))
						logging.Infof("[KRB5] AS-RACE winner=%s winnerDuration=%s totalDuration=%s candidates=%d",
							res.kdc, res.duration, time.Since(raceStart), len(candidates))
					}
					remaining := len(candidates) - i - 1
					if remaining > 0 {
						go func(remaining int, ch <-chan loginResult, winner *client.Client) {
							for j := 0; j < remaining; j++ {
								other := <-ch
								if other.client != nil && other.client != winner {
									other.client.Destroy()
								}
							}
						}(remaining, resultCh, winner)
					}
					return res.client, nil
				}
				if res.client != nil {
					res.client.Destroy()
				}
				lastErr = res.err
			}

			if s.debugKrb5 {
				logging.Infof("[KRB5] AS-RACE winner=none totalDuration=%s candidates=%d", time.Since(raceStart), len(candidates))
			}

			if lastErr != nil {
				return nil, fmt.Errorf("kerberos login failed across %d KDCs: %v", len(candidates), lastErr)
			}
			return nil, fmt.Errorf("kerberos login failed across %d KDCs", len(candidates))
		}

		if s.debugKrb5 {
			logging.Infof("[KRB5] AS-REQ principal=%s realm=%s kdc=%s", principal, realm, kdcAddr)
		}

		if err := krbClient.AffirmLogin(); err != nil {
			return nil, fmt.Errorf("kerberos login failed: %v", err)
		}

		if s.debugKrb5 {
			expiry, _ := s.ticketCache.GetTGTExpiry(krbClient, realm)
			logging.Infof("[KRB5] AS-REP principal=%s realm=%s kdc=%s (expires: %s)",
				principal, realm, kdcAddr, s.ticketCache.FormatExpiry(expiry))
		}
		s.setActiveClientWithCacheKey(krbClient, cacheKey)
		s.SetCacheKey(principal)

		return krbClient, nil
	})

	if s.debugKrb5 && shared {
		logging.Infof("[KRB5] Reused in-flight login for %s", principal)
	}

	if err != nil {
		return nil, err
	}

	if loggedInClient, ok := result.(*client.Client); ok && loggedInClient != nil {
		krbClient = loggedInClient
	}

	return krbClient, nil
}

// GetServiceTicket returns a cached or newly acquired service ticket for the SPN.
// Uses the singleton's active client (set via SetActiveClient or maintained during login/bind operations).
func (s *Service) GetServiceTicket(spn string) (messages.Ticket, types.EncryptionKey, bool, error) {
	stats.IncKRB()
	krbClient := s.getActiveClient()
	if krbClient == nil {
		return messages.Ticket{}, types.EncryptionKey{}, false, fmt.Errorf("kerberos client not available (not set via bind or GetGSSAPIClient)")
	}
	activeCacheKey := s.getActiveCacheKey()

	requestSPN, explicitRealm := splitSPNRealm(spn)
	if requestSPN == "" {
		return messages.Ticket{}, types.EncryptionKey{}, false, fmt.Errorf("service principal name is empty")
	}

	routingRealm := explicitRealm
	if routingRealm == "" {
		routingRealm = realmForSPN(krbClient, spn)
	}
	if s.operationCtx != nil {
		if err := s.operationCtx.Err(); err != nil {
			return messages.Ticket{}, types.EncryptionKey{}, false, err
		}
		ensureRealmKDCs(krbClient.Config, routingRealm, []string{contextKDCURL}, true)
		if explicitRealm != "" {
			if krbClient.Config.DomainRealm == nil {
				krbClient.Config.DomainRealm = make(krbconfig.DomainRealm)
			}
			parts := strings.Split(requestSPN, "/")
			if len(parts) > 1 {
				krbClient.Config.DomainRealm[strings.ToLower(parts[1])] = routingRealm
			}
		}
		ticket, key, err := krbClient.GetServiceTicket(requestSPN)
		return ticket, key, false, err
	}

	if ticket, ekey, ok := krbClient.GetCachedTicket(spn); ok {
		stats.IncKRBCacheHit()
		if s.debugCache {
			logging.Infof("[KRB5-CACHE] TGS cache hit for SPN: %s", spn)
		}
		return ticket, ekey, true, nil
	}
	if requestSPN != spn {
		if ticket, ekey, ok := krbClient.GetCachedTicket(requestSPN); ok {
			stats.IncKRBCacheHit()
			if s.debugCache {
				logging.Infof("[KRB5-CACHE] TGS cache hit for SPN: %s (requested as %s)", requestSPN, spn)
			}
			return ticket, ekey, true, nil
		}
	}
	stats.IncKRBCacheMiss()

	groupKey := fmt.Sprintf("tgs|%s|%s", strings.ToUpper(routingRealm), requestSPN)

	result, err, shared := s.ticketGroup.Do(groupKey, func() (interface{}, error) {
		if ticket, ekey, ok := krbClient.GetCachedTicket(spn); ok {
			if s.debugCache {
				logging.Infof("[KRB5-CACHE] TGS cache hit for SPN: %s", spn)
			}
			return tgsResult{ticket: ticket, ekey: ekey, cached: true}, nil
		}
		if requestSPN != spn {
			if ticket, ekey, ok := krbClient.GetCachedTicket(requestSPN); ok {
				if s.debugCache {
					logging.Infof("[KRB5-CACHE] TGS cache hit for SPN: %s (requested as %s)", requestSPN, spn)
				}
				return tgsResult{ticket: ticket, ekey: ekey, cached: true}, nil
			}
		}

		if s.debugKrb5 {
			logging.Infof("[KRB5] TGS backtrace for request spn=%s request=%s realm=%s:\n%s",
				spn, requestSPN, strings.ToUpper(routingRealm), strings.TrimSpace(string(debug.Stack())))
		}

		candidates := s.ensureRealmKDCsForRequests(krbClient, routingRealm, "")
		template, ok := s.templateForRealm(routingRealm)
		if !ok || len(candidates) == 0 {
			ticket, ekey, gErr := krbClient.GetServiceTicket(requestSPN)
			if gErr != nil {
				return nil, gErr
			}
			return tgsResult{ticket: ticket, ekey: ekey, cached: false}, nil
		}

		type tgsAttempt struct {
			result tgsResult
			client *client.Client
			err    error
			kdc    string
			dur    time.Duration
		}

		raceStart := time.Now()
		attemptCh := make(chan tgsAttempt, len(candidates))
		for _, candidate := range candidates {
			candidate := candidate
			if s.debugKrb5 {
				logging.Infof("[KRB5] TGS-REQ spn=%s request=%s realm=%s kdc=%s", spn, requestSPN, strings.ToUpper(routingRealm), candidate)
			}
			go func() {
				attemptStart := time.Now()
				attemptClient, cErr := s.newClientForKDC(template, candidate)
				if cErr != nil {
					attemptCh <- tgsAttempt{err: cErr, kdc: candidate, dur: time.Since(attemptStart)}
					return
				}
				if lErr := attemptClient.AffirmLogin(); lErr != nil {
					attemptCh <- tgsAttempt{client: attemptClient, err: lErr, kdc: candidate, dur: time.Since(attemptStart)}
					return
				}
				ticket, ekey, gErr := attemptClient.GetServiceTicket(requestSPN)
				if gErr != nil {
					attemptCh <- tgsAttempt{client: attemptClient, err: gErr, kdc: candidate, dur: time.Since(attemptStart)}
					return
				}
				attemptCh <- tgsAttempt{result: tgsResult{ticket: ticket, ekey: ekey, cached: false}, client: attemptClient, err: nil, kdc: candidate, dur: time.Since(attemptStart)}
			}()
		}

		var lastErr error
		for i := 0; i < len(candidates); i++ {
			attempt := <-attemptCh
			if s.debugKrb5 {
				if attempt.err != nil {
					logging.Infof("[KRB5] TGS-RACE attempt spn=%s request=%s realm=%s kdc=%s duration=%s result=failed err=%v", spn, requestSPN, strings.ToUpper(routingRealm), attempt.kdc, attempt.dur, attempt.err)
				} else {
					logging.Infof("[KRB5] TGS-RACE attempt spn=%s request=%s realm=%s kdc=%s duration=%s result=success", spn, requestSPN, strings.ToUpper(routingRealm), attempt.kdc, attempt.dur)
				}
			}
			if attempt.err == nil {
				if attempt.client != nil {
					// Promote winning client so successful TGS is retained in singleton-visible cache.
					s.setActiveClientWithCacheKey(attempt.client, activeCacheKey)
					if activeCacheKey != "" {
						s.setCachedClient(activeCacheKey, attempt.client)
					}
				}
				if s.debugKrb5 {
					logging.Infof("[KRB5] TGS-RACE winner spn=%s request=%s realm=%s kdc=%s winnerDuration=%s totalDuration=%s candidates=%d",
						spn, requestSPN, strings.ToUpper(routingRealm), attempt.kdc, attempt.dur, time.Since(raceStart), len(candidates))
				}
				winner := attempt.client
				remaining := len(candidates) - i - 1
				if remaining > 0 {
					go func(remaining int, ch <-chan tgsAttempt, winner *client.Client) {
						for j := 0; j < remaining; j++ {
							other := <-ch
							if other.client != nil && other.client != winner {
								other.client.Destroy()
							}
						}
					}(remaining, attemptCh, winner)
				}
				return attempt.result, nil
			}
			if attempt.client != nil {
				attempt.client.Destroy()
			}
			lastErr = attempt.err
		}

		if s.debugKrb5 {
			logging.Infof("[KRB5] TGS-RACE winner=none spn=%s request=%s realm=%s totalDuration=%s candidates=%d", spn, requestSPN, strings.ToUpper(routingRealm), time.Since(raceStart), len(candidates))
		}

		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("failed to get service ticket for %s", requestSPN)
	})

	if s.debugKrb5 && shared {
		logging.Infof("[KRB5] Reused in-flight TGS request for %s", spn)
	}

	if err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, false, err
	}

	if r, ok := result.(tgsResult); ok {
		return r.ticket, r.ekey, r.cached, nil
	}

	return messages.Ticket{}, types.EncryptionKey{}, false, fmt.Errorf("invalid TGS result type")
}

func splitSPNRealm(spn string) (string, string) {
	spn = strings.TrimSpace(spn)
	if spn == "" {
		return "", ""
	}
	if idx := strings.LastIndex(spn, "@"); idx != -1 {
		service := strings.TrimSpace(spn[:idx])
		realm := strings.TrimSpace(spn[idx+1:])
		return service, strings.ToUpper(realm)
	}
	return spn, ""
}

type tgsResult struct {
	ticket messages.Ticket
	ekey   types.EncryptionKey
	cached bool
}

func (s *Service) templateForCacheKey(cacheKey string) (clientTemplate, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	template, ok := s.templates[cacheKey]
	return template, ok
}

func (s *Service) templateForRealm(realm string) (clientTemplate, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	template, ok := s.realmTpl[strings.ToUpper(realm)]
	return template, ok
}

func (s *Service) setCachedClient(cacheKey string, krbClient *client.Client) {
	if krbClient == nil {
		return
	}
	if cache, ok := s.cache.(*memoryClientCache); ok {
		cache.mu.Lock()
		cache.clients[cacheKey] = krbClient
		cache.mu.Unlock()
	}
}

func (s *Service) setActiveClient(krbClient *client.Client) {
	s.setActiveClientWithCacheKey(krbClient, "")
}

func (s *Service) setActiveClientWithCacheKey(krbClient *client.Client, cacheKey string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.activeClient = krbClient
	if cacheKey != "" {
		s.activeCacheKey = cacheKey
	}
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

// GetExpiry returns the expiry time for a cached service ticket SPN.
// It only checks cached tickets and does NOT initiate a TGS request.
func (s *Service) GetExpiry(spn string) (time.Time, bool) {
	krbClient := s.getActiveClient()
	if krbClient == nil {
		return time.Time{}, false
	}

	// Use the ticket cache to query expiry (only checks existing cache, doesn't request new tickets)
	return s.ticketCache.GetTicketExpiry(krbClient, spn)
}

func (s *Service) newClientForKDC(template clientTemplate, kdc string) (*client.Client, error) {
	if template.keytab == "" || template.principal == "" || template.realm == "" || kdc == "" {
		return nil, fmt.Errorf("insufficient template/KDC data to build kerberos client")
	}

	username := template.principal
	if idx := strings.Index(username, "@"); idx != -1 {
		username = username[:idx]
	}

	kt, err := keytabLoad(template.keytab)
	if err != nil {
		return nil, fmt.Errorf("failed to load keytab: %v", err)
	}

	krb5conf := s.config.NewConfig()
	krb5conf.LibDefaults.DNSLookupKDC = false
	krb5conf.LibDefaults.DefaultRealm = strings.ToUpper(template.realm)
	ensureRealmKDCs(krb5conf, template.realm, []string{kdc}, true)
	s.config.EnsureTGSOptions(krb5conf)

	return client.NewWithKeytab(username, strings.ToUpper(template.realm), kt, krb5conf,
		client.DisablePAFXFAST(true),
	), nil
}

func (s *Service) kdcCandidatesForRealm(realm, kdcAddr string) []string {
	candidates := make([]string, 0)
	seen := make(map[string]struct{})

	addCandidate := func(candidate string) {
		normalized := normalizeKDCAddress(candidate)
		if normalized == "" {
			return
		}
		if _, ok := seen[normalized]; ok {
			return
		}
		seen[normalized] = struct{}{}
		candidates = append(candidates, normalized)
	}

	addCandidate(kdcAddr)

	realmDomain := strings.ToLower(strings.TrimSuffix(realm, "."))
	if realmDomain != "" {
		for _, host := range krbServersForDomain(realmDomain) {
			addCandidate(host)
		}
	}

	return candidates
}

func (s *Service) ensureRealmKDCsForRequests(krbClient *client.Client, realm, kdcOverride string) []string {
	candidates := s.kdcCandidatesForRealm(realm, kdcOverride)
	if krbClient == nil || krbClient.Config == nil || len(candidates) == 0 {
		return candidates
	}
	replace := kdcOverride != ""
	ensureRealmKDCs(krbClient.Config, realm, candidates, replace)
	if s.debugKrb5 {
		logging.Infof("[KRB5] Seeded realm %s with %d KDC candidates for requests", strings.ToUpper(realm), len(candidates))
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

	if strings.Count(kdc, ":") > 1 && !strings.HasPrefix(kdc, "[") {
		return net.JoinHostPort(kdc, "88")
	}

	if strings.Contains(kdc, ":") {
		if host, port, err := net.SplitHostPort("[" + kdc + "]"); err == nil {
			return net.JoinHostPort(host, port)
		}
	}

	return net.JoinHostPort(kdc, "88")
}

// EnsureRealmKDC updates the cached client configuration with the provided KDC.
// If replace is true, the KDC list for the realm is replaced with kdcAddr.
// Uses the singleton's active client for configuration updates.
func (s *Service) EnsureRealmKDC(realm, kdcAddr string, replace bool) {
	krbClient := s.getActiveClient()
	if krbClient == nil || krbClient.Config == nil || kdcAddr == "" {
		return
	}
	ensureRealmKDCs(krbClient.Config, realm, []string{kdcAddr}, replace)
}

// EnsureRealmKDCsFromDomain seeds a realm with KRB-enabled DCs discovered by dcrouter.
// Returns the number of KDC entries configured for the realm.
// Uses the singleton's active client for configuration updates.
func (s *Service) EnsureRealmKDCsFromDomain(realmOrDomain string, replace bool) int {
	krbClient := s.getActiveClient()
	if krbClient == nil || krbClient.Config == nil || realmOrDomain == "" {
		return 0
	}
	candidates := s.kdcCandidatesForRealm(realmOrDomain, "")
	if len(candidates) == 0 {
		return 0
	}
	ensureRealmKDCs(krbClient.Config, realmOrDomain, candidates, replace)
	if s.debugKrb5 {
		logging.Infof("[KRB5] Seeded realm %s with %d KRB-enabled DCs from dcrouter", strings.ToUpper(realmOrDomain), len(candidates))
	}
	return len(candidates)
}

// ensureRealmKDCs updates the realm KDC list, optionally replacing existing entries.
func ensureRealmKDCs(cfg *krbconfig.Config, realm string, kdcs []string, replace bool) {
	if cfg == nil || realm == "" || len(kdcs) == 0 {
		return
	}
	upperRealm := strings.ToUpper(realm)
	for i := range cfg.Realms {
		if strings.EqualFold(cfg.Realms[i].Realm, upperRealm) {
			if replace {
				cfg.Realms[i].KDC = append([]string(nil), kdcs...)
				return
			}
			for _, kdc := range kdcs {
				exists := false
				for _, existing := range cfg.Realms[i].KDC {
					if existing == kdc {
						exists = true
						break
					}
				}
				if !exists {
					cfg.Realms[i].KDC = append(cfg.Realms[i].KDC, kdc)
				}
			}
			return
		}
	}
	cfg.Realms = append(cfg.Realms, krbconfig.Realm{Realm: upperRealm, KDC: append([]string(nil), kdcs...)})
}

// realmForSPN determines the realm used for a service ticket request.
func realmForSPN(krbClient *client.Client, spn string) string {
	if idx := strings.LastIndex(spn, "@"); idx != -1 {
		return strings.ToUpper(spn[idx+1:])
	}
	if krbClient != nil && krbClient.Config != nil {
		return strings.ToUpper(krbClient.Config.LibDefaults.DefaultRealm)
	}
	return ""
}

// keytabLoad wraps keytab loading for testability.
var keytabLoad = func(path string) (*keytab.Keytab, error) {
	return keytab.Load(path)
}
