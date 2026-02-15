package krb5

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	krbconfig "github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/otuschhoff/adbind/pkg/logging"
)

// ServiceOptions configures the singleton Kerberos service behavior.
type ServiceOptions struct {
	DebugKrb5                bool
	DebugGSSAPI              bool
	DebugGSSAPISPNCandidates bool
}

// Service provides a singleton Kerberos service with centralized caching.
type Service struct {
	mu            sync.Mutex
	cache         ClientCache
	config        ConfigBuilder
	ticketCache   TicketCache
	debugKrb5     bool
	debugGSSAPI   bool
	debugSPN      bool
	loginMu       sync.Mutex
	loginInFlight map[string]*loginFlight
}

type loginFlight struct {
	done chan struct{}
	err  error
}

var (
	defaultService *Service
	serviceOnce    sync.Once
)

// DefaultService returns the singleton Kerberos service instance.
func DefaultService() *Service {
	serviceOnce.Do(func() {
		defaultService = &Service{
			cache:         NewMemoryClientCache(),
			config:        NewConfigBuilder(),
			ticketCache:   NewTicketCache(),
			loginInFlight: make(map[string]*loginFlight),
		}
	})
	return defaultService
}

// Configure updates the singleton service settings and debug flags.
func (s *Service) Configure(opts ServiceOptions) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.debugKrb5 = opts.DebugKrb5
	s.debugGSSAPI = opts.DebugGSSAPI
	s.debugSPN = opts.DebugGSSAPISPNCandidates

	if s.cache != nil {
		s.cache.SetDebug(opts.DebugKrb5)
	}
	if s.config != nil {
		s.config.SetDebug(opts.DebugKrb5)
	}
	if s.ticketCache != nil {
		s.ticketCache.SetDebug(opts.DebugKrb5)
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

// CacheKey returns the cache key for a principal/keytab pair.
func (s *Service) CacheKey(principal, keytab string) string {
	return s.config.MakeCacheKey(principal, keytab)
}

// GetOrCreateClient returns a cached Kerberos client or creates a new one.
// If replaceKDC is true, the KDC list for the realm is replaced with kdcAddr.
func (s *Service) GetOrCreateClient(cfg Config, kdcAddr string, replaceKDC bool) (*client.Client, bool, error) {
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

	cacheKey := s.config.MakeCacheKey(cfg.Principal, cfg.Keytab)
	krbClient, fromCache, err := s.cache.GetOrCreate(cacheKey, func() (*client.Client, error) {
		krb5conf := s.config.NewConfig()
		krb5conf.LibDefaults.DNSLookupKDC = false
		krb5conf.LibDefaults.DefaultRealm = realm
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

	if fromCache && kdcAddr != "" {
		ensureRealmKDCs(krbClient.Config, principalRealm, []string{kdcAddr}, replaceKDC)
	}

	return krbClient, fromCache, nil
}

// EnsureLogin ensures the client has a valid TGT, performing an AS exchange if needed.
func (s *Service) EnsureLogin(krbClient *client.Client, cacheKey, principal, realm, kdcAddr string, fromCache bool) error {
	if krbClient == nil {
		return fmt.Errorf("kerberos client is nil")
	}

	if fromCache {
		if expiry, ok := s.ticketCache.GetTGTExpiry(krbClient, realm); ok {
			if time.Now().UTC().Before(expiry) {
				if s.debugKrb5 {
					logging.Infof("[KRB5] Using cached TGT for realm %s (expires: %s)", realm, s.ticketCache.FormatExpiry(expiry))
				}
				return nil
			}
		}
	}

	if cacheKey == "" {
		cacheKey = s.CacheKey(principal, "")
	}

	flight, leader := s.getOrStartLogin(cacheKey)
	if !leader {
		<-flight.done
		return flight.err
	}

	defer s.finishLogin(cacheKey, flight)

	if s.debugKrb5 {
		logging.Infof("[KRB5] AS-REQ principal=%s realm=%s kdc=%s", principal, realm, kdcAddr)
	}

	if err := krbClient.AffirmLogin(); err != nil {
		flight.err = fmt.Errorf("kerberos login failed: %v", err)
		return flight.err
	}

	if s.debugKrb5 {
		expiry, _ := s.ticketCache.GetTGTExpiry(krbClient, realm)
		logging.Infof("[KRB5] AS-REP principal=%s realm=%s kdc=%s (expires: %s)",
			principal, realm, kdcAddr, s.ticketCache.FormatExpiry(expiry))
	}

	flight.err = nil
	return nil
}

func (s *Service) getOrStartLogin(cacheKey string) (*loginFlight, bool) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.loginInFlight == nil {
		s.loginInFlight = make(map[string]*loginFlight)
	}
	if existing, ok := s.loginInFlight[cacheKey]; ok {
		return existing, false
	}
	flight := &loginFlight{done: make(chan struct{})}
	s.loginInFlight[cacheKey] = flight
	return flight, true
}

func (s *Service) finishLogin(cacheKey string, flight *loginFlight) {
	s.loginMu.Lock()
	delete(s.loginInFlight, cacheKey)
	s.loginMu.Unlock()
	close(flight.done)
}

// GetServiceTicket returns a cached or newly acquired service ticket for the SPN.
// If kdcOverride is provided, it replaces the realm KDC list for this request.
func (s *Service) GetServiceTicket(krbClient *client.Client, spn, kdcOverride string) (messages.Ticket, types.EncryptionKey, bool, error) {
	if krbClient == nil {
		return messages.Ticket{}, types.EncryptionKey{}, false, fmt.Errorf("kerberos client is nil")
	}

	if kdcOverride != "" {
		realm := realmForSPN(krbClient, spn)
		if s.debugKrb5 {
			logging.Infof("[KRB5] Using KDC override %s for realm %s", kdcOverride, realm)
		}
		ensureRealmKDCs(krbClient.Config, realm, []string{kdcOverride}, true)
	}

	if ticket, ekey, ok := krbClient.GetCachedTicket(spn); ok {
		return ticket, ekey, true, nil
	}

	ticket, ekey, err := krbClient.GetServiceTicket(spn)
	return ticket, ekey, false, err
}

// EnsureRealmKDC updates the cached client configuration with the provided KDC.
// If replace is true, the KDC list for the realm is replaced with kdcAddr.
func (s *Service) EnsureRealmKDC(krbClient *client.Client, realm, kdcAddr string, replace bool) {
	if krbClient == nil || krbClient.Config == nil || kdcAddr == "" {
		return
	}
	ensureRealmKDCs(krbClient.Config, realm, []string{kdcAddr}, replace)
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
