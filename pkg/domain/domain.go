// Package domain manages discovery and directory services for an Active Directory domain.
package domain

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/adbind/internal/domainname"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domain/discovery"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/ldap/v3"
)

const defaultDiscoveryInterval = time.Minute

// Config supplies a domain generation's machine credentials, directory settings,
// and discovery and refresh options.
type Config struct {
	// Routing is the runtime's live topology, even when this generation pins
	// its own controller set. A standalone domain owns it when nil.
	Routing           *dcrouter.Owner
	Metrics           *stats.Collector
	CacheWriter       ldapcache.Writer
	MachineService    *krb5.Service
	KerberosOwner     *krb5.Owner
	Resolver          *dns.CachingResolver
	Observe           observe.Hooks
	CredentialBackend credentialbackend.Kind
	ServiceLimits     netutil.Limits
	DNSDomain         string
	HomeDirBasePath   string

	KerberosKeytab            string
	KerberosPrincipal         string
	JoinIdentity              *keytabutil.JoinIdentity
	KerberosServiceSPN        string
	KerberosKDCOverride       string
	KerberosKrbtgtKDCOverride string
	LDAPPageSize              int
	LDAPBaseDN                string
	LDAPServer                string
	UseTLS                    bool
	DisableLDAPReadHedge      bool
	LDAPProxyReads            bool

	DebugLDAP              bool
	Records                *logging.RecordRegistry
	TLSCAFile              string
	TLSRevocation          string
	Protection             string
	LDAPTrust              *ldaptransport.Trust
	ExternalInfrastructure bool
	IsolatedKerberos       bool
	// FollowDiscovery opts externally owned infrastructure into live topology;
	// prepared generations otherwise retain their frozen router snapshot.
	FollowDiscovery bool

	NegativeDNSCacheTTL  time.Duration
	DNSFallbackWait      time.Duration
	DNSBootstrapFallback string
	DebugKrb5            bool
	DebugKrb5Cache       bool
	DebugGSSAPI          bool
	DebugGSSAPISPN       bool
	DebugDNSCache        bool
	DebugDNSLookups      bool
	DebugDNSMgr          bool

	PollInterval   time.Duration
	WatchedDNLimit int `yaml:"maxwatcheddns" json:"MaxWatchedDNs"`

	TrustDomainRescanInterval time.Duration
	DCRescanInterval          time.Duration
	SiteRescanInterval        time.Duration
	EnableCLDAP               bool
	DisableLDAPAutoRefresh    bool
}

// Domain holds a generation's controller routing, directory clients, and identity state.
// Request-scoped views created by WithContext share the same generation.
type Domain struct {
	logger *logging.Logger

	*domainState
	requestCtx context.Context
}

type domainState struct {
	dnsDomain string
	baseDN    string
	cfg       Config

	router             *dcrouter.Router
	machineService     *krb5.Service
	ownsMachineService bool

	dnsEnsureMu sync.Mutex
	krbEnsureMu sync.Mutex

	mu                     sync.RWMutex
	dcClients              map[string]*ldapclient.ADClient // fqdn(lower) -> client
	ldapBorrowers          map[*ldapclient.ADClient]int
	ldapRetired            map[*ldapclient.ADClient]bool
	ldapDrainChanged       chan struct{}
	ldapConnecting         map[string]chan struct{}
	ldapGeneration         map[string]uint64
	ldapEndpoints          map[string]string
	ldapPendingEndpoints   map[string]string
	ldapTopologyGeneration uint64
	proxyCredentialTrust   string
	newLDAPClient          func(context.Context, ldapclient.Config) (*ldapclient.ADClient, error)
	lifecycleCtx           context.Context
	lifecycleCancel        context.CancelFunc
	lastUSN                map[string]uint64 // fqdn(lower) -> highestCommittedUSN
	refreshFlights         netutil.Flights
	watchedDN              map[string]struct{} // dn(lower) -> watched

	stateMu           sync.RWMutex
	state             State
	stateAt           time.Time
	stateStopped      bool
	stateGeneration   uint64
	runtimeHealth     map[dcrouter.DCRole]dcrouter.HealthSnapshot
	startupMilestones map[State]time.Time
	hookSlots         chan struct{}
	hookDropped       uint64
	stateDCRouter     bool
	stateDNS          bool
	stateDiscover     bool
	stateKRB          bool
	stateLDAP         bool
	nextHookID        uint64
	stateHooks        map[State]map[uint64]func(StateSnapshot)
	targetHooks       map[Target]map[uint64]func(TargetSnapshot)
	targetWaiters     map[Target][]chan struct{}

	stopOnce sync.Once
	closeMu  sync.Mutex
	stopCh   chan struct{}
	wg       sync.WaitGroup

	unsubLDAP     func()
	unsubKRB      func()
	unsubHealth   func()
	unsubTopology func()
	poolWake      chan struct{}

	dnsResolverSvc io.Closer
	krbProxySvc    io.Closer
	joinedWarmup   sync.Once
	dnsOptimize    sync.Once
	trustScanOnce  sync.Once

	trustCacheMu       sync.RWMutex
	trustDomainCache   []ldapclient.TrustedDomainInfo
	trustDomainAt      time.Time
	trustDomainScanMu  sync.Mutex
	trustDomainCond    *sync.Cond
	trustDomainBusy    bool
	trustedWarmups     sync.Map
	dcScanOnce         sync.Once
	dcCacheMu          sync.RWMutex
	dcCache            map[string][]CachedDC
	dcCacheAt          time.Time
	dnSAMVerifyMu      sync.Mutex
	dnSAMVerifyStarted bool                // guarded by mu
	dnSAMVerifyPending map[string]struct{} // membership of dnSAMVerifyQueue
	dnSAMVerifyQueue   []string
	dnSAMVerifyLast    map[string]time.Time
	domainInfoScanOnce sync.Once
	domainInfoCacheMu  sync.RWMutex
	domainInfoCache    map[string]*Info
	listGroupsWarmGate chan struct{}
	listGroupsWarmed   bool
	domainMetaMu       sync.RWMutex
	cachedNetbiosName  string
	cachedDomainSID    SID

	idx        *index
	identities identityCandidates
}

type ldapClientCandidate struct {
	fqdn   string
	client *ldapclient.ADClient
}

type ldapQueryResult[T any] struct {
	fqdn   string
	client *ldapclient.ADClient
	result T
	err    error
}

func validateNewDomainConfig(appLogger *logging.Logger, cfg *Config) (string, string, error) {
	if cfg.CacheWriter.State == nil {
		cfg.CacheWriter.State = ldapcache.NewState(appLogger, nil)
	}
	backend, err := credentialbackend.Parse(string(cfg.CredentialBackend))
	if err != nil {
		return "", "", fmt.Errorf("parse machine credential backend: %w", err)
	}
	if err := credentialbackend.RequireAvailable(backend); err != nil {
		return "", "", fmt.Errorf("select available machine credential backend: %w", err)
	}
	cfg.CredentialBackend = backend
	dnsDomain := domainname.Normalize(cfg.DNSDomain)
	if dnsDomain == "" {
		return "", "", errors.New("domain dns name is required")
	}
	if cfg.KerberosKeytab == "" || cfg.KerberosPrincipal == "" {
		return "", "", errors.New("kerberos keytab/principal required")
	}
	baseDN := domaininfo.DomainToBaseDN(dnsDomain)
	if cfg.LDAPBaseDN != "" {
		baseDN = cfg.LDAPBaseDN
	}
	if baseDN == "" {
		return "", "", fmt.Errorf("failed to derive base DN for %s", dnsDomain)
	}
	return dnsDomain, baseDN, nil
}

// New creates an unstarted domain generation. It requires a DNS domain, a
// Kerberos keytab and principal, and an available credential backend.
func New(appLogger *logging.Logger, cfg Config) (*Domain, error) {
	dnsDomain, baseDN, err := validateNewDomainConfig(appLogger, &cfg)
	if err != nil {
		return nil, err
	}

	configureDomainResolvers(appLogger, &cfg, dnsDomain)
	d := &Domain{logger: appLogger, domainState: &domainState{
		dnsDomain:          dnsDomain,
		baseDN:             baseDN,
		cfg:                cfg,
		router:             cfg.Routing.GetDomainRouter(dnsDomain),
		dcClients:          make(map[string]*ldapclient.ADClient),
		lastUSN:            make(map[string]uint64),
		watchedDN:          make(map[string]struct{}),
		state:              StateCreated,
		stateAt:            time.Now().UTC(),
		stateHooks:         make(map[State]map[uint64]func(StateSnapshot)),
		targetHooks:        make(map[Target]map[uint64]func(TargetSnapshot)),
		targetWaiters:      make(map[Target][]chan struct{}),
		stopCh:             make(chan struct{}),
		dcCache:            make(map[string][]CachedDC),
		dnSAMVerifyPending: make(map[string]struct{}),
		dnSAMVerifyLast:    make(map[string]time.Time),
		domainInfoCache:    make(map[string]*Info),
		idx:                newIndex(appLogger, dnsDomain, nil),
	}}
	d.trustDomainCond = sync.NewCond(&d.trustDomainScanMu)
	d.machineService = cfg.MachineService
	d.idx.metrics = cfg.Metrics
	d.idx.cacheState = cfg.CacheWriter.State
	d.idx.stores = cfg.CacheWriter.State.Persistence()
	if d.machineService == nil {
		service, svcErr := cfg.KerberosOwner.NewMachineService(cfg.CredentialBackend, d.machineConfig(), cfg.KerberosKDCOverride)
		if svcErr != nil {
			return nil, fmt.Errorf("initialize machine credential service: %w", svcErr)
		}
		d.machineService, d.ownsMachineService = service, true
	} else if valErr := d.machineService.ValidateMachineConfig(d.machineConfig(), cfg.KerberosKDCOverride); valErr != nil {
		return nil, fmt.Errorf("validate machine credential configuration: %w", valErr)
	}
	if cfg.ExternalInfrastructure && !cfg.FollowDiscovery {
		d.router = d.router.Fork()
	}
	d.lifecycleCtx, d.lifecycleCancel = context.WithCancel(context.Background())
	return d, nil
}

// DNSDomain returns the generation's normalized DNS domain name.
func (d *Domain) DNSDomain() string { return d.dnsDomain }

func (d *Domain) machineConfig() krb5.Config {
	return krb5.Config{
		Metrics:  d.cfg.Metrics,
		Resolver: d.cfg.Resolver,
		Keytab:   d.cfg.KerberosKeytab, Principal: d.cfg.KerberosPrincipal,
		DNSDomain:  d.dnsDomain,
		ServiceSPN: d.cfg.KerberosServiceSPN,
		DebugKrb5:  d.cfg.DebugKrb5, DebugKrb5Cache: d.cfg.DebugKrb5Cache,
		DebugGSSAPI: d.cfg.DebugGSSAPI, DebugGSSAPISPNCandidates: d.cfg.DebugGSSAPISPN,
	}
}

// VerifyMachineCredentials borrows the generation's credential cache without
// creating or closing another owner. No raw client or key material is returned.
func (d *Domain) VerifyMachineCredentials(ctx context.Context) error {
	if ctx == nil {
		return errors.New("machine verification context is nil")
	}
	d.mu.Lock()
	select {
	case <-d.stopCh:
		d.mu.Unlock()
		return ErrStopped
	default:
	}
	d.wg.Add(1)
	d.mu.Unlock()
	defer d.wg.Done()
	work, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	stop := context.AfterFunc(d.lifecycleCtx, func() {
		defer close(done)
		cancel()
	})
	defer func() {
		if !stop() {
			<-done
		}
		cancel()
	}()
	lease, _, err := d.machineService.AcquireClient(work, d.machineConfig(), d.cfg.KerberosKDCOverride, false)
	if lease != nil {
		lease.Release()
	}
	if err != nil {
		return fmt.Errorf("verify machine credentials: %w", err)
	}
	return nil
}

// WithContext returns a view that shares the generation and uses ctx for
// context-aware queries. A nil context falls back to context.Background.
func (d *Domain) WithContext(ctx context.Context) *Domain {
	return &Domain{logger: d.logger, domainState: d.domainState, requestCtx: ctx}
}

func (d *Domain) queryContext() context.Context {
	if d.requestCtx != nil {
		return d.requestCtx
	}
	return context.Background()
}

// Router exposes the underlying dcrouter for transitional callers.
// Prefer Domain DC getters for new code paths.
func (d *Domain) Router() *dcrouter.Router { return d.router }

// Start initializes routing and bindings, warms cached indexes, and starts
// refresh and scanner workers. Use Close to stop the generation.
func (d *Domain) Start(_ context.Context, cfg Config) error {
	if err := credentialbackend.RequireAvailable(cfg.CredentialBackend); err != nil {
		return fmt.Errorf("start domain with configured credential backend: %w", err)
	}
	select {
	case <-d.stopCh:
		return ErrStopped
	default:
	}
	interval := cfg.PollInterval
	if interval <= 0 {
		interval = defaultDiscoveryInterval
	}

	if err := d.startDCRouter(cfg); err != nil {
		return err
	}
	d.startDNSAMVerificationLoop()
	// Warm persisted indexes early so cache-first lookups are fast before LDAP comes online.
	d.rebuildIndexesFromCache()
	if err := d.startDiscoveryAndBindings(cfg); err != nil {
		return err
	}
	if err := d.startCacheRefresh(interval); err != nil {
		return err
	}
	d.startManagedScanners(cfg)
	return nil
}

func (d *Domain) startManagedScanners(cfg Config) {
	d.StartTrustDomainScanner(cfg.TrustDomainRescanInterval)
	d.StartDomainDCScanner(cfg.DCRescanInterval)
	d.StartDomainInfoScanner(InfoScannerOptions{
		SiteRefreshInterval: cfg.SiteRescanInterval,
		EnableCLDAP:         cfg.EnableCLDAP,
	})
}

func (d *Domain) startDCRouter(cfg Config) error {
	_ = cfg
	d.bindRuntimeHealth()
	d.setState(StateDCRouterReady)
	return nil
}

func (d *Domain) startDiscoveryAndBindings(cfg Config) error {
	if !cfg.ExternalInfrastructure {
		if err := d.startDNSInfrastructure(cfg); err != nil {
			return err
		}
		if err := d.startKRBInfrastructure(cfg); err != nil {
			return err
		}
	}
	if err := d.startDiscovery(); err != nil {
		return err
	}
	if err := d.startLDAPPool(cfg); err != nil {
		return err
	}
	return nil
}

func (d *Domain) startDiscovery() error {
	if d.cfg.ExternalInfrastructure {
		d.setState(StateDiscovered)
		return nil
	}
	// Ensure domain discovery has run at least once.
	if err := discovery.EnsureDomainDiscovered(d.cfg.Routing, d.dnsDomain, d.cfg.Resolver); err != nil {
		d.logger.Debugf("[DOMAIN] DiscoverDomain(%s) failed: %v", d.dnsDomain, err)
	}
	d.setState(StateDiscovered)
	return nil
}

// EnsureDNS ensures DNS resolver infrastructure is online for this domain.
// It is safe to call repeatedly.
func (d *Domain) EnsureDNS(ctx context.Context) error {
	if d.DNSOnline() {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("ensure domain DNS: %w", err)
	}

	d.dnsEnsureMu.Lock()
	defer d.dnsEnsureMu.Unlock()

	if d.DNSOnline() {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("ensure domain DNS after waiting: %w", err)
	}
	if err := d.startDNSInfrastructureLocked(d.cfg); err != nil {
		return err
	}
	if !d.DNSOnline() {
		return errors.New("dns resolver service unavailable")
	}
	return d.WaitFor(ctx, TargetDNSOnline)
}

// EnsureKRB ensures KRB infrastructure is online for this domain.
// It is safe to call repeatedly.
func (d *Domain) EnsureKRB(ctx context.Context) error {
	if d.KRBOnline() {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("ensure domain Kerberos: %w", err)
	}

	d.krbEnsureMu.Lock()
	defer d.krbEnsureMu.Unlock()

	if d.KRBOnline() {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("ensure domain Kerberos after waiting: %w", err)
	}
	if err := d.startKRBInfrastructureLocked(d.cfg); err != nil {
		return err
	}
	if !d.KRBOnline() {
		return errors.New("krb infrastructure unavailable")
	}
	return d.WaitFor(ctx, TargetKRBOnline)
}

func (d *Domain) startDNSInfrastructure(cfg Config) error {
	d.dnsEnsureMu.Lock()
	defer d.dnsEnsureMu.Unlock()
	return d.startDNSInfrastructureLocked(cfg)
}

func (d *Domain) startDNSInfrastructureLocked(cfg Config) error {
	select {
	case <-d.stopCh:
		return ErrStopped
	default:
	}
	if d.dnsResolverSvc != nil {
		return nil
	}
	svc, err := dns.StartLocalResolverServiceWithLimits(d.logger, "127.0.0.1:53", cfg.ServiceLimits, d.cfg.Resolver)
	if err != nil {
		d.logger.Infof("[DOMAIN] DNS resolver service disabled: %v", err)
		return nil
	}
	d.dnsResolverSvc = svc
	d.logger.Infof("[DOMAIN] DNS resolver service enabled on localhost:53 (UDP/TCP)")
	d.setState(StateDNSReady)
	d.stateMu.RLock()
	generation := d.stateGeneration
	d.stateMu.RUnlock()
	d.applyRuntimeHealth(generation, d.serviceHealth(dcrouter.DCRoleDNS))
	return nil
}

func (d *Domain) startKRBInfrastructure(cfg Config) error {
	d.krbEnsureMu.Lock()
	defer d.krbEnsureMu.Unlock()
	return d.startKRBInfrastructureLocked(cfg)
}

func (d *Domain) startKRBInfrastructureLocked(cfg Config) error {
	select {
	case <-d.stopCh:
		return ErrStopped
	default:
	}
	if d.krbProxySvc != nil {
		return nil
	}

	svc, err := cfg.KerberosOwner.StartProxyServiceWithLimits("127.0.0.1:88", cfg.ServiceLimits)
	if err != nil {
		d.logger.Infof("[DOMAIN] KRB5 proxy service disabled: %v", err)
		return nil
	}
	d.krbProxySvc = svc
	d.logger.Infof("[DOMAIN] KRB5 proxy service enabled on :88 (UDP/TCP)")
	return nil
}

func (d *Domain) startLDAPPool(cfg Config) error {
	d.poolWake = make(chan struct{}, 1)
	d.stateMu.RLock()
	generation := d.stateGeneration
	d.stateMu.RUnlock()
	d.unsubTopology = d.router.OnTopology(func(snapshot dcrouter.TopologySnapshot) {
		d.reconcileLDAPSnapshot(snapshot)
		for _, role := range []dcrouter.DCRole{dcrouter.DCRoleDNS, dcrouter.DCRoleKRB, dcrouter.DCRoleLDAP} {
			d.applyRuntimeHealth(generation, d.serviceHealth(role))
		}
		select {
		case d.poolWake <- struct{}{}:
		default:
		}
	})
	d.wg.Add(1)
	go d.runLDAPPoolRecovery()
	// Connect to already-known LDAP DCs.
	dcs, _ := d.GetLdapDCs()
	for _, dc := range dcs {
		if !cfg.ExternalInfrastructure {
			d.connectLDAPDC(cfg, dc)
		}
	}

	// Subscribe to future LDAP DC discoveries.
	d.unsubLDAP = d.router.AddOnDcRoleAddLDAP(func(host string, dc *dcrouter.DC) {
		_ = host
		if dc == nil {
			return
		}
		d.connectLDAPDC(cfg, toAdDC(*dc, ""))
	})
	return nil
}

func (d *Domain) runLDAPPoolRecovery() {
	defer d.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-d.stopCh:
			return
		case <-d.poolWake:
			d.recoverLDAPContext(d.lifecycleCtx)
		case <-ticker.C:
			if d.ldapRecoveryNeeded() {
				d.recoverLDAPContext(d.lifecycleCtx)
			}
		}
	}
}

func (d *Domain) startCacheRefresh(interval time.Duration) error {
	if d.cfg.DisableLDAPAutoRefresh {
		d.logger.Infof("[DOMAIN] LDAP auto-refresh disabled by configuration")
		return nil
	}

	// Delay cache refresh startup until LDAP is available.
	d.wg.Go(func() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-d.stopCh:
				cancel()
			case <-ctx.Done():
			}
		}()

		if err := d.WaitFor(ctx, TargetLDAPOnline); err != nil {
			return
		}

		// Best-effort rebuild of username/group indexes from existing persisted cache.
		d.rebuildIndexesFromCache()

		// Start USN poller after LDAP readiness target is reached.
		d.pollUSNLoop(interval)
	})
	return nil
}

// Close stops admission and joins owned work. Failed child drains remain owned
// for a later Close; credentials are released only after all dependents drain.
// Callers must release LDAP leases and must not call Close from owned work.
func (d *Domain) Close() error {
	d.stopOnce.Do(func() {
		d.setState(StateStopped)
		d.mu.Lock()
		close(d.stopCh)
		if d.lifecycleCancel != nil {
			d.lifecycleCancel()
		}
		d.mu.Unlock()
		d.dnSAMVerifyMu.Lock()
		clear(d.dnSAMVerifyPending)
		d.dnSAMVerifyQueue = nil
		clear(d.dnSAMVerifyLast)
		d.dnSAMVerifyMu.Unlock()
		if d.unsubLDAP != nil {
			d.unsubLDAP()
		}
		if d.unsubKRB != nil {
			d.unsubKRB()
		}
		if d.unsubHealth != nil {
			d.unsubHealth()
		}
		if d.unsubTopology != nil {
			d.unsubTopology()
		}
	})
	d.closeMu.Lock()
	defer d.closeMu.Unlock()

	d.wg.Wait()

	err := errors.Join(
		closeDomainService("dns", &d.dnsEnsureMu, &d.dnsResolverSvc),
		closeDomainService("kerberos", &d.krbEnsureMu, &d.krbProxySvc),
		d.drainLDAPClients(),
	)
	if err != nil {
		return err
	}
	if d.ownsMachineService {
		cleanup, cancel := context.WithTimeout(context.Background(), ldaputil.OperationTimeout)
		defer cancel()
		if err := d.machineService.Shutdown(cleanup); err != nil {
			return fmt.Errorf("domain machine credential shutdown: %w", err)
		}
	}
	return nil
}

func (d *Domain) drainLDAPClients() error {
	d.mu.Lock()
	var clients []*ldapclient.ADClient
	for fqdn, client := range d.dcClients {
		if d.retireLDAPClientLocked(client) {
			clients = append(clients, client)
		}
		delete(d.dcClients, fqdn)
	}
	d.mu.Unlock()
	for _, client := range clients {
		d.closeRetiredLDAPClient(client)
	}
	cleanup, cancel := context.WithTimeout(context.Background(), d.cfg.ServiceLimits.WithDefaults().ShutdownTimeout)
	defer cancel()
	for {
		d.mu.Lock()
		borrowed, retired := len(d.ldapBorrowers), len(d.ldapRetired)
		if borrowed == 0 && retired == 0 {
			d.mu.Unlock()
			return nil
		}
		if err := cleanup.Err(); err != nil {
			d.mu.Unlock()
			return fmt.Errorf("domain LDAP drain pending: %d borrowed clients, %d retired transports: %w", borrowed, retired, err)
		}
		if d.ldapDrainChanged == nil {
			d.ldapDrainChanged = make(chan struct{})
		}
		changed := d.ldapDrainChanged
		d.mu.Unlock()
		select {
		case <-changed:
		case <-cleanup.Done():
		}
	}
}

// Close attempts are serialized and startup is fenced by stopCh. Do not hold
// the startup or domain locks across callbacks that may need either lock.
func closeDomainService(name string, mu *sync.Mutex, owner *io.Closer) error {
	mu.Lock()
	service := *owner
	mu.Unlock()
	if service == nil {
		return nil
	}
	if err := service.Close(); err != nil {
		return fmt.Errorf("domain %s shutdown: %w", name, err)
	}
	mu.Lock()
	*owner = nil
	mu.Unlock()
	return nil
}

func (d *Domain) connectLDAPDC(cfg Config, dc AdDC) {
	d.connectLDAPDCContext(context.Background(), cfg, dc)
}

func (d *Domain) connectLDAPDCContext(ctx context.Context, cfg Config, dc AdDC) {
	ctx, cancel := context.WithTimeout(ctx, ldaputil.OperationTimeout)
	defer cancel()
	if d.lifecycleCtx != nil {
		stop := context.AfterFunc(d.lifecycleCtx, cancel)
		defer stop()
	}
	fqdn := strings.ToLower(strings.TrimSpace(dc.FQDN))
	if fqdn == "" {
		return
	}

	previous, pending, generation := d.reserveLDAPConnection(ctx, fqdn, dc)
	if pending == nil {
		return
	}
	defer d.wg.Done()
	defer func() {
		d.mu.Lock()
		delete(d.ldapConnecting, fqdn)
		delete(d.ldapPendingEndpoints, fqdn)
		close(pending)
		d.mu.Unlock()
	}()
	attempt, admitted := d.router.BeginAttempt(fqdn, dcrouter.DCRoleLDAP)
	if !admitted {
		return
	}

	client, err := d.openLDAPConnection(ctx, cfg, dc, fqdn)
	if err == nil && client.LDAPConn() != nil {
		_, err = client.WithContext(ctx).Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false, "(objectClass=*)", []string{attrHighestCommittedUSN}, nil))
	}
	feedback := d.ldapConnectionFeedback(ctx, fqdn, generation, previous, err)
	if err != nil {
		d.router.FinishAttempt(attempt, feedback)
		if client != nil {
			client.Close()
		}
		d.logger.Debugf("[DOMAIN] LDAP connect failed domain=%s dc=%s: %v", d.dnsDomain, fqdn, err)
		return
	}
	if !d.installLDAPConnection(ctx, fqdn, dc, generation, previous, client) {
		client.Close()
		d.router.FinishAttempt(attempt, context.Canceled)
		return
	}
	d.router.FinishAttempt(attempt, nil)
	d.ldapConnectionReady(client, fqdn)
}

func (d *Domain) ldapConnectionFeedback(ctx context.Context, fqdn string, generation uint64, previous *ldapclient.ADClient, err error) error {
	feedback := err
	if previous != nil && err != nil {
		feedback = context.Canceled
	}
	d.mu.RLock()
	current := generation == d.ldapGeneration[fqdn]
	d.mu.RUnlock()
	if ctx.Err() != nil || !current {
		feedback = context.Canceled
	}
	return feedback
}

func (d *Domain) reserveLDAPConnection(ctx context.Context, fqdn string, dc AdDC) (*ldapclient.ADClient, chan struct{}, uint64) {
	d.mu.Lock()
	select {
	case <-d.stopCh:
		d.mu.Unlock()
		return nil, nil, 0
	default:
	}
	previous := d.dcClients[fqdn]
	if len(d.ldapRetired) >= 16 {
		d.mu.Unlock()
		return nil, nil, 0
	}
	if previous != nil && d.ldapEndpoints[fqdn] == endpointSignature(dc) {
		d.mu.Unlock()
		return nil, nil, 0
	}
	if pending := d.ldapConnecting[fqdn]; pending != nil {
		d.mu.Unlock()
		select {
		case <-pending:
		case <-ctx.Done():
		}
		return nil, nil, 0
	}
	if d.ldapConnecting == nil {
		d.ldapConnecting = make(map[string]chan struct{})
	}
	if d.ldapGeneration == nil {
		d.ldapGeneration = make(map[string]uint64)
	}
	if d.ldapPendingEndpoints == nil {
		d.ldapPendingEndpoints = make(map[string]string)
	}
	pending := make(chan struct{})
	d.ldapConnecting[fqdn] = pending
	d.wg.Add(1)
	d.ldapPendingEndpoints[fqdn] = endpointSignature(dc)
	generation := d.ldapGeneration[fqdn]
	d.mu.Unlock()
	return previous, pending, generation
}

func (d *Domain) openLDAPConnection(ctx context.Context, cfg Config, dc AdDC, fqdn string) (*ldapclient.ADClient, error) {
	server := fmt.Sprintf("ldap://%s:389", fqdn)
	if endpoint, err := ldaptransport.Endpoint(cfg.LDAPServer); cfg.LDAPServer != "" && err == nil &&
		strings.EqualFold(strings.TrimSuffix(endpoint.Hostname(), "."), fqdn) {
		server = cfg.LDAPServer
	}
	factory := d.newLDAPClient
	if factory == nil {
		factory = func(ctx context.Context, cfg ldapclient.Config) (*ldapclient.ADClient, error) {
			return ldapclient.NewADClientContext(ctx, d.logger, cfg)
		}
	}
	client, err := factory(ctx, ldapclient.Config{
		Routing:                   cfg.Routing,
		LoopGuard:                 cfg.Routing.LoopGuard(),
		Metrics:                   cfg.Metrics,
		CacheWriter:               cfg.CacheWriter,
		Dialer:                    DirectoryDialer{dc: dc, guard: cfg.Routing.LoopGuard()},
		MachineService:            d.machineService,
		KerberosOwner:             cfg.KerberosOwner,
		Resolver:                  d.cfg.Resolver,
		Server:                    server,
		ProxySearch:               cfg.LDAPProxyReads,
		BaseDN:                    d.baseDN,
		HomeDirBasePath:           cfg.HomeDirBasePath,
		UseTLS:                    cfg.UseTLS,
		TLSCAFile:                 cfg.TLSCAFile,
		TLSRevocation:             cfg.TLSRevocation,
		Protection:                cfg.Protection,
		Trust:                     cfg.LDAPTrust,
		Isolated:                  cfg.IsolatedKerberos,
		Domain:                    "",
		DNSDomain:                 d.dnsDomain,
		PageSize:                  cfg.LDAPPageSize,
		KerberosKeytab:            cfg.KerberosKeytab,
		CredentialBackend:         cfg.CredentialBackend,
		KerberosPrincipal:         cfg.KerberosPrincipal,
		JoinIdentity:              cfg.JoinIdentity,
		KerberosServiceSPN:        cfg.KerberosServiceSPN,
		KerberosKDCOverride:       cfg.KerberosKDCOverride,
		KerberosKrbtgtKDCOverride: cfg.KerberosKrbtgtKDCOverride,
		DebugLDAP:                 cfg.DebugLDAP,
		Records:                   cfg.Records,
		DebugKrb5:                 cfg.DebugKrb5,
		DebugKrb5Cache:            cfg.DebugKrb5Cache,
		DebugGSSAPI:               cfg.DebugGSSAPI,
		DebugGSSAPISPNCandidates:  cfg.DebugGSSAPISPN,
	})
	if client == nil && err == nil {
		err = errors.New("LDAP factory returned no client")
	}
	return client, err
}

func (d *Domain) installLDAPConnection(ctx context.Context, fqdn string, dc AdDC, generation uint64, previous, client *ldapclient.ADClient) bool {
	d.mu.Lock()
	stopped := false
	select {
	case <-d.stopCh:
		stopped = true
	default:
	}
	if existing := d.dcClients[fqdn]; existing != previous || stopped || ctx.Err() != nil || generation != d.ldapGeneration[fqdn] {
		d.mu.Unlock()
		return false
	}
	d.dcClients[fqdn] = client
	if d.ldapEndpoints == nil {
		d.ldapEndpoints = make(map[string]string)
	}
	d.ldapEndpoints[fqdn] = endpointSignature(dc)
	closePrevious := previous != client && d.retireLDAPClientLocked(previous)
	d.mu.Unlock()
	if closePrevious {
		d.closeRetiredLDAPClient(previous)
	}
	return true
}

func (d *Domain) ldapConnectionReady(client *ldapclient.ADClient, fqdn string) {
	d.logger.Infof("[DOMAIN] Connected LDAP DC domain=%s dc=%s", d.dnsDomain, fqdn)
	if client.LDAPConn() == nil {
		return
	}
	d.triggerJoinedDomainWarmup(client, fqdn)
	d.triggerDomainDNSOptimization(client, fqdn)
	d.setState(StateLDAPOnline)
	d.setState(StateOnline)

	// Proactively refresh watched objects only when auto-refresh is enabled.
	if !d.cfg.DisableLDAPAutoRefresh {
		d.refreshWatchedObjectsForDC(fqdn)
	}
}

func (d *Domain) triggerJoinedDomainWarmup(client *ldapclient.ADClient, dcFQDN string) {
	if client == nil || d.cfg.IsolatedKerberos {
		return
	}
	d.joinedWarmup.Do(func() {
		d.logger.Infof("[DOMAIN] Starting joined-domain LDAP ticket warmup (dc=%s)", dcFQDN)
		client.WarmupJoinedDomainLDAPTickets()
	})
}

func (d *Domain) triggerDomainDNSOptimization(client *ldapclient.ADClient, dcFQDN string) {
	if client == nil || d.cfg.IsolatedKerberos {
		return
	}
	d.dnsOptimize.Do(func() {
		if err := client.OptimizeDNSServersForDomain(); err != nil {
			d.logger.Warnf("[DOMAIN] DNS optimization skipped for %s via %s: %v", d.dnsDomain, dcFQDN, err)
			return
		}
		d.logger.Infof("[DOMAIN] DNS optimization applied for %s via %s", d.dnsDomain, dcFQDN)
	})
}

func (d *Domain) pickClient() (*ldapclient.ADClient, func()) {
	clients := d.orderedLDAPClients()
	for _, candidate := range clients {
		if release, ok := d.borrowLDAPClient(candidate); ok {
			return candidate.client.WithContext(d.queryContext()), release
		}
	}
	return nil, func() {}
}

func (d *Domain) orderedLDAPClients() []ldapClientCandidate {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.dcClients) == 0 {
		return nil
	}

	ordered := make([]ldapClientCandidate, 0, len(d.dcClients))
	seen := make(map[string]struct{}, len(d.dcClients))

	for _, dc := range d.router.GetAllDCsWithRole(dcrouter.DCRoleLDAP) {
		fqdn := strings.ToLower(strings.TrimSpace(dc.FQDN))
		if fqdn != "" {
			if c := d.dcClients[fqdn]; c != nil {
				ordered = append(ordered, ldapClientCandidate{fqdn: fqdn, client: c})
				seen[fqdn] = struct{}{}
			}
		}
	}

	keys := make([]string, 0, len(d.dcClients))
	for fqdn, client := range d.dcClients {
		if client == nil {
			continue
		}
		if _, ok := seen[fqdn]; ok {
			continue
		}
		keys = append(keys, fqdn)
	}
	sort.Strings(keys)
	for _, fqdn := range keys {
		ordered = append(ordered, ldapClientCandidate{fqdn: fqdn, client: d.dcClients[fqdn]})
	}
	sort.SliceStable(ordered, func(first, second int) bool {
		return healthRank(d.router.Health(ordered[first].fqdn, dcrouter.DCRoleLDAP).Status) < healthRank(d.router.Health(ordered[second].fqdn, dcrouter.DCRoleLDAP).Status)
	})

	return ordered
}

func healthRank(status dcrouter.HealthStatus) int {
	switch status {
	case dcrouter.HealthHealthy:
		return 0
	case dcrouter.HealthUnknown:
		return 1
	case dcrouter.HealthDegraded, dcrouter.HealthUnavailable, dcrouter.HealthStopped:
		return 2
	}
	return 2
}

func isRetryableLDAPError(err error) bool {
	return dcrouter.Retryable(err)
}

func logLDAPQueryFailure(appLogger *logging.Logger, d *Domain, opName string, target string, fqdn string, err error) {
	appLogger.Warnf("[DOMAIN] %s failed domain=%s target=%s dc=%s kind=%s err=%v", opName, d.dnsDomain, target, fqdn, dcrouter.ClassifyError(err), err)
}

type timedLDAPRead[T any] struct {
	value   T
	elapsed time.Duration
}

func withLDAPFailoverTimed[T any](d *Domain, opName string, target string, fn func(*ldapclient.ADClient) (T, error)) (timedLDAPRead[T], error) {
	return withLDAPFailoverTimedContext(
		d.queryContext(), d, opName, target,
		func(ctx context.Context, client *ldapclient.ADClient) (T, error) { return fn(client.WithContext(ctx)) },
	)
}

func ldapContextError(ctx context.Context) error {
	status := ctx.Err()
	if status == nil {
		return nil
	}
	cause := context.Cause(ctx)
	if !errors.Is(status, cause) {
		status = errors.Join(status, cause)
	}
	return fmt.Errorf("LDAP read context: %w", status)
}

func (d *Domain) reserveLDAPAttempt(candidate ldapClientCandidate) (dcrouter.Attempt, func()) {
	var zero dcrouter.Attempt
	release, borrowed := d.borrowLDAPClient(candidate)
	if !borrowed {
		return zero, nil
	}
	attempt, ok := d.router.BeginAttempt(candidate.fqdn, dcrouter.DCRoleLDAP)
	if !ok {
		release()
		return zero, nil
	}
	return attempt, release
}

func hedgeLDAPReads[T any](
	ctx context.Context,
	next func() (func(context.Context) (T, error), func()),
	delay time.Duration,
) (netutil.HedgeResult[T], error) {
	checks := []func(){}
	admit := func() (func(context.Context) (T, error), bool) {
		run, abandon := next()
		if run == nil {
			return nil, false
		}
		started := false
		checks = append(checks, func() {
			if !started {
				abandon()
			}
		})
		return func(ctx context.Context) (T, error) {
			started = true
			return run(ctx)
		}, true
	}
	result, err := netutil.Hedge(ctx, admit, delay, isRetryableLDAPError, nil)
	// The runner joins workers before we inspect which reservations were claimed.
	for _, cleanup := range checks {
		cleanup()
	}
	if err != nil {
		return result, fmt.Errorf("hedged LDAP read: %w", err)
	}
	return result, nil
}

func withLDAPFailoverTimedContext[T any](ctx context.Context, d *Domain, opName string, target string, fn func(context.Context, *ldapclient.ADClient) (T, error)) (timedLDAPRead[T], error) {
	ctx, cancel := context.WithTimeout(ctx, ldaputil.OperationTimeout)
	defer cancel()
	select {
	case <-d.stopCh:
		return timedLDAPRead[T]{}, ErrStopped
	default:
	}
	if d.lifecycleCtx != nil {
		stop := context.AfterFunc(d.lifecycleCtx, cancel)
		defer stop()
	}
	if err := ldapContextError(ctx); err != nil {
		return timedLDAPRead[T]{}, err
	}
	clients := d.orderedLDAPClients()
	if len(clients) == 0 {
		d.recoverLDAPContext(ctx)
		clients = d.orderedLDAPClients()
	}
	if err := ldapContextError(ctx); err != nil {
		return timedLDAPRead[T]{}, err
	}
	if len(clients) == 0 {
		return timedLDAPRead[T]{}, fmt.Errorf("%s failed: no LDAP DC connection available for domain %s", opName, d.dnsDomain)
	}

	start := time.Now()
	admit := ldapReadAdmission(d, clients, opName, target, fn)
	delay := ldapReadHedgeDelay
	if d.cfg.DisableLDAPReadHedge {
		delay = -1
	}
	result, err := hedgeLDAPReads(ctx, admit, delay)
	if canceled := ldapContextError(ctx); canceled != nil {
		return timedLDAPRead[T]{elapsed: time.Since(start)}, errors.Join(err, canceled)
	}
	if err == nil {
		return timedLDAPRead[T]{value: result.Value.result, elapsed: time.Since(start)}, nil
	}
	if result.Attempts == 0 && ctx.Err() == nil {
		err = ldap.NewError(ldap.LDAPResultUnavailable, errors.New("all LDAP candidates are in backoff"))
	}
	return timedLDAPRead[T]{elapsed: time.Since(start)}, fmt.Errorf("%s failed across %d LDAP DCs for %s: %w", opName, result.Attempts, target, err)
}

func ldapReadAdmission[T any](
	d *Domain,
	clients []ldapClientCandidate,
	opName, target string,
	fn func(context.Context, *ldapclient.ADClient) (T, error),
) func() (func(context.Context) (ldapQueryResult[T], error), func()) {
	next := 0
	return func() (func(context.Context) (ldapQueryResult[T], error), func()) {
		for next < len(clients) {
			candidate := clients[next]
			next++
			attempt, release := d.reserveLDAPAttempt(candidate)
			if release == nil {
				continue
			}
			return func(ctx context.Context) (ldapQueryResult[T], error) {
					defer release()
					attemptCtx, cancel := context.WithTimeout(ctx, ldapAttemptTimeout)
					defer cancel()
					result, err := fn(attemptCtx, candidate.client)
					d.finishLDAPReadAttempt(ctx, candidate, attempt, opName, target, err)
					reply := ldapQueryResult[T]{fqdn: candidate.fqdn, client: candidate.client, result: result, err: err}
					if err != nil {
						return reply, fmt.Errorf("%s: %w", candidate.fqdn, err)
					}
					return reply, nil
				}, func() {
					d.router.FinishAttempt(attempt, context.Canceled)
					release()
				}
		}
		return nil, nil
	}
}

func (d *Domain) finishLDAPReadAttempt(
	ctx context.Context,
	candidate ldapClientCandidate,
	attempt dcrouter.Attempt,
	opName, target string,
	err error,
) {
	d.mu.RLock()
	current := d.dcClients[candidate.fqdn] == candidate.client
	d.mu.RUnlock()
	feedback := err
	if ctx.Err() != nil || !current {
		feedback = context.Canceled
	}
	d.router.FinishAttempt(attempt, feedback)
	if err != nil && ctx.Err() == nil {
		logLDAPQueryFailure(d.logger, d, opName, target, candidate.fqdn, err)
		if dcrouter.ClassifyError(err) == dcrouter.FailureTransport {
			d.retireLDAPCandidate(candidate)
		}
	}
}

func (d *Domain) watchDN(dn string) {
	dn = strings.ToLower(strings.TrimSpace(dn))
	if dn == "" {
		return
	}
	d.mu.Lock()
	limit := d.cfg.WatchedDNLimit
	if limit <= 0 {
		limit = config.DefaultWatchedDNLimit
	}
	if len(d.watchedDN) >= limit {
		for old := range d.watchedDN {
			delete(d.watchedDN, old)
			break
		}
	}
	d.watchedDN[dn] = struct{}{}
	d.mu.Unlock()
}

func (d *Domain) rebuildIndexesFromCache() {
	// Index rebuild is best-effort and only depends on persisted records.
	_ = d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
		if rec.DN == "" {
			return nil
		}
		d.idx.MaybeIndexRecord(rec)
		return nil
	})
}

func (d *Domain) iterateCachedObjects(callback func(ldapcache.ObjectRecord) error) error {
	visit := callback
	if domainname.Normalize(d.dnsDomain) != d.dnsDomain {
		// Preserve the caller's original scope for legacy, noncanonical domains.
		visit = func(record ldapcache.ObjectRecord) error {
			if !strings.EqualFold(ldapcache.DomainForDN(record.DN), d.dnsDomain) {
				return nil
			}
			return callback(record)
		}
	}
	err := d.LDAPCacheState().IterateDomainObjectRecordsContext(d.queryContext(), d.identityStore(), d.dnsDomain, visit)
	if err != nil {
		return fmt.Errorf("iterate cached domain objects: %w", err)
	}
	return nil
}
