package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"time"

	ldapv3 "github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/handlers"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldap"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/server"
	"github.com/otuschhoff/adbind/pkg/sshconfig"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/spf13/cobra"
)

var version = "v0.1.0+dev"

func main() {
	var (
		configPath        string
		debugKrb5         bool
		debugGSSAPI       bool
		debugGSSAPISPN    bool
		debugLDAP         bool
		debugSocket       bool
		debugSockRq       bool
		debugDNSCache     bool
		debugDNSLookups   bool
		debugDNSMgr       bool
		debugDCRouter     bool
		debugKrb5Cache    bool
		anonymousRootBind bool
		gssapiSPN         string
		pprofEnabled      bool
		pprofAddr         string
		pprofBlockRate    int
		pprofMutexFrac    int
	)

	rootCmd := &cobra.Command{
		Use:           "adbind",
		Short:         "Active Directory winbindd protocol handler",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Initialize logger with debug flag
			debugEnabled := debugKrb5 || debugKrb5Cache || debugGSSAPI || debugGSSAPISPN || debugLDAP || debugSocket || debugSockRq || debugDNSCache || debugDNSLookups || debugDNSMgr || debugDCRouter
			if err := logging.Init(debugEnabled); err != nil {
				log.Printf("Warning: failed to initialize systemd journal logger: %v", err)
			}
			logger := logging.Default()

			if pprofEnabled {
				addr := pprofAddr
				if addr == "" {
					addr = "127.0.0.1:6060"
				}
				if pprofBlockRate > 0 {
					runtime.SetBlockProfileRate(pprofBlockRate)
					logger.Infof("pprof block profiling enabled (rate=%d)", pprofBlockRate)
				}
				if pprofMutexFrac > 0 {
					runtime.SetMutexProfileFraction(pprofMutexFrac)
					logger.Infof("pprof mutex profiling enabled (fraction=%d)", pprofMutexFrac)
				}
				go func() {
					logger.Infof("pprof enabled on http://%s/debug/pprof/", addr)
					if err := http.ListenAndServe(addr, nil); err != nil {
						logger.Warnf("pprof server stopped: %v", err)
					}
				}()
			}

			logger.Infof("Loading configuration from: %s", configPath)
			cfg, err := config.LoadConfig(configPath)
			if err != nil {
				return fmt.Errorf("failed to load configuration: %w", err)
			}

			if err := cfg.Validate(); err != nil {
				return fmt.Errorf("invalid configuration: %w", err)
			}

			if store, err := persist.InitializeGlobal(""); err != nil {
				logger.Warnf("Persistent cache disabled: %v", err)
			} else {
				logger.Infof("Persistent cache enabled at %s", store.Dir())
				if err := dcrouter.RestoreStateFromPersist(); err != nil {
					logger.Warnf("Persistent DC state restore skipped: %v", err)
				}
				defer func() {
					if err := persist.CloseGlobal(); err != nil {
						logger.Warnf("Persistent cache close failed: %v", err)
					}
				}()
			}

			statsStop := make(chan struct{})
			defer close(statsStop)
			go stats.StartPeriodicStatsLogger(statsStop)

			logger.Infof("Starting adbind version %s", version)
			if cfg.Domain.NameAuto || cfg.Domain.Name == "" {
				logger.Infof("Domain: %s", cfg.Domain.DNSDomain)
			} else {
				logger.Infof("Domain: %s (%s)", cfg.Domain.Name, cfg.Domain.DNSDomain)
			}
			logger.Infof("Socket path: %s", cfg.SocketPath)

			listener, usingSystemd, err := server.SystemdListener()
			if err != nil {
				return fmt.Errorf("failed to get systemd listener: %w", err)
			}

			if !usingSystemd {
				if _, err := os.Stat(cfg.SocketPath); err != nil && !os.IsNotExist(err) {
					return fmt.Errorf("failed to check socket path: %w", err)
				}
			}

			ldapConfig := ldapclient.Config{
				Server:                   cfg.LDAP.Server,
				BindDN:                   cfg.LDAP.BindDN,
				BindPassword:             cfg.LDAP.BindPassword,
				BaseDN:                   cfg.LDAP.BaseDN,
				UseTLS:                   cfg.LDAP.UseTLS,
				Domain:                   cfg.Domain.Name,
				DNSDomain:                cfg.Domain.DNSDomain,
				PageSize:                 cfg.LDAP.PageSize,
				NegativeDNSCacheTTL:      time.Duration(cfg.DNSCache.NegativeTTLMins) * time.Minute,
				DNSFallbackWait:          time.Duration(cfg.DNSCache.DNSFallbackWaitMS) * time.Millisecond,
				DebugKrb5:                debugKrb5,
				DebugKrb5Cache:           debugKrb5Cache,
				DebugGSSAPI:              debugGSSAPI,
				DebugGSSAPISPNCandidates: debugGSSAPISPN,
				DebugLDAP:                debugLDAP,
				DebugDNSCache:            debugDNSCache,
				DebugDNSLookups:          debugDNSLookups,
				AllowAnonymousRootBind:   anonymousRootBind,
			}
			// Initialize singleton DNS resolver (must be done before creating AD client)
			dns.InitializeGlobalResolver(dns.ResolverOptions{
				NegativeTTL:   ldapConfig.NegativeDNSCacheTTL,
				FallbackWait:  ldapConfig.DNSFallbackWait,
				DebugCache:    ldapConfig.DebugDNSCache,
				DebugLookups:  ldapConfig.DebugDNSLookups,
				DebugManager:  debugDNSMgr,
				PrimaryDomain: ldapConfig.DNSDomain,
			})

			dnsResolverSvc, dnsSvcErr := dns.StartLocalResolverService()
			if dnsSvcErr != nil {
				logger.Warnf("DNS resolver service disabled: %v", dnsSvcErr)
			} else {
				logger.Infof("DNS resolver service enabled on localhost:53 (UDP/TCP)")
				defer dnsResolverSvc.Close()
				defer func() {
					if err := dns.RemoveProxyNameserverFromResolvConf(); err != nil {
						logger.Warnf("DNS resolver shutdown resolv.conf cleanup skipped: %v", err)
					}
				}()
			}

			krbProxySvc, krbProxyErr := krb5.StartProxyService()
			if krbProxyErr != nil {
				logger.Warnf("KRB5 proxy service disabled: %v", krbProxyErr)
			} else {
				logger.Infof("KRB5 proxy service enabled on :88 (UDP/TCP)")
				defer func() {
					if err := krb5.RestoreLocalKrb5ConfAfterProxy(ldapConfig.DNSDomain); err != nil {
						logger.Warnf("KRB5 proxy shutdown krb5.conf restore skipped: %v", err)
					}
				}()
				defer krbProxySvc.Close()
			}

			// Enable DC router debugging if requested
			if debugDCRouter {
				dcrouter.SetDCRouterDebug(true)
			}

			// SSH Kerberos/GSSAPI config is only enabled once the primary domain has KRB-capable DCs.
			var sshKerberosOnce sync.Once
			applySSHIfKerberosReady := func(trigger string) {
				if ldapConfig.DNSDomain == "" {
					return
				}
				router := dcrouter.GetDomainRouter(ldapConfig.DNSDomain)
				krbDCs := router.GetAllDCsWithRole(dcrouter.DCRoleKRB)
				if len(krbDCs) == 0 {
					return
				}
				sshKerberosOnce.Do(func() {
					logger.Infof("Enabling SSH Kerberos/GSSAPI config (trigger=%s krbDCs=%d)", trigger, len(krbDCs))
					if err := sshconfig.ConfigureKerberosGSSAPI(); err != nil {
						logger.Warnf("SSH Kerberos/GSSAPI config skipped: %v", err)
					}
				})
			}
			if ldapConfig.DNSDomain != "" {
				router := dcrouter.GetDomainRouter(ldapConfig.DNSDomain)
				router.AddOnDcRoleAddKRB(func(host string, dc *dcrouter.DC) {
					_ = host
					_ = dc
					applySSHIfKerberosReady("KRB-role callback")
				})
			}

			// Initialize DC discovery for the primary/joined domain
			if ldapConfig.DNSDomain != "" {
				if err := dcrouter.DiscoverDomain(ldapConfig.DNSDomain); err != nil {
					logger.Warnf("Initial domain discovery failed for %s: %v", ldapConfig.DNSDomain, err)
				} else if krbProxySvc != nil {
					applySSHIfKerberosReady("DiscoverDomain completion")
					if err := krb5.SyncLocalKrb5ConfForProxy(ldapConfig.DNSDomain); err != nil {
						logger.Warnf("KRB5 proxy krb5.conf sync skipped: %v", err)
					}
					if dnsResolverSvc != nil {
						if err := dns.SyncLocalResolvConfForResolver(ldapConfig.DNSDomain); err != nil {
							logger.Warnf("DNS resolver resolv.conf sync skipped: %v", err)
						}
					}
				} else if dnsResolverSvc != nil {
					applySSHIfKerberosReady("DiscoverDomain completion")
					if err := dns.SyncLocalResolvConfForResolver(ldapConfig.DNSDomain); err != nil {
						logger.Warnf("DNS resolver resolv.conf sync skipped: %v", err)
					}
				}
			}

			deferredHandler := server.NewDeferredHandler()
			var srv *server.Server
			if usingSystemd {
				srv, err = server.NewServerWithListener(cfg.SocketPath, deferredHandler, listener)
			} else {
				srv, err = server.NewServer(cfg.SocketPath, deferredHandler)
			}
			if err != nil {
				return fmt.Errorf("failed to create server: %w", err)
			}
			srv.SetDebugSocketSetup(debugSocket)
			srv.SetDebugSocketRequests(debugSockRq)

			if debugDNSCache {
				logger.Info("DNS cache debugging enabled")
			}
			if debugKrb5Cache {
				logger.Info("Kerberos cache debugging enabled")
			}

			if cfg.Kerberos != nil {
				if gssapiSPN != "" {
					cfg.Kerberos.ServiceSPN = gssapiSPN
				}
				ldapConfig.KerberosKeytab = cfg.Kerberos.Keytab
				ldapConfig.KerberosPrincipal = cfg.Kerberos.Principal
				ldapConfig.KerberosServiceSPN = cfg.Kerberos.ServiceSPN
				ldapConfig.KerberosKDCOverride = cfg.Kerberos.KDCOverride
				ldapConfig.KerberosKrbtgtKDCOverride = cfg.Kerberos.KrbtgtKDCOverride
				logger.Infof("Using Kerberos authentication with principal: %s", cfg.Kerberos.Principal)
				if cfg.Kerberos.ServiceSPN != "" {
					logger.Infof("Using GSSAPI service SPN override: %s", cfg.Kerberos.ServiceSPN)
				}
				if cfg.Kerberos.KDCOverride != "" {
					logger.Infof("Using Kerberos KDC override: %s", cfg.Kerberos.KDCOverride)
				}
				if cfg.Kerberos.KrbtgtKDCOverride != "" {
					logger.Infof("Using Kerberos krbtgt KDC override: %s", cfg.Kerberos.KrbtgtKDCOverride)
				}
			}

			errCh := make(chan error, 1)
			go func() {
				errCh <- srv.Start()
			}()

			select {
			case err := <-errCh:
				return fmt.Errorf("server error: %w", err)
			default:
			}

			sigChan := make(chan os.Signal, 1)
			signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
			var adClient *ldapclient.ADClient
			var domainObj *domain.Domain
			go func() {
				<-sigChan
				logger.Info("Shutting down...")
				if dnsResolverSvc != nil {
					_ = dnsResolverSvc.Close()
					if err := dns.RemoveProxyNameserverFromResolvConf(); err != nil {
						logger.Warnf("DNS resolver shutdown resolv.conf cleanup skipped: %v", err)
					}
				}
				if krbProxySvc != nil {
					if err := krb5.RestoreLocalKrb5ConfAfterProxy(ldapConfig.DNSDomain); err != nil {
						logger.Warnf("KRB5 proxy shutdown krb5.conf restore skipped: %v", err)
					}
					_ = krbProxySvc.Close()
				}
				srv.Stop()
				if adClient != nil {
					adClient.Close()
				}
				if domainObj != nil {
					_ = domainObj.Close()
				}
				_ = persist.CloseGlobal()
				os.Exit(0)
			}()

			// Create LDAP subsystem with components
			// Create a mock connection provider for now (will be wired with real LDAP conn in future)
			ldapConnProvider := &mockLDAPConnProvider{
				conn:      nil, // Will be provided when real LDAP integration happens
				baseDN:    ldapConfig.BaseDN,
				domain:    ldapConfig.Domain,
				dnsDomain: ldapConfig.DNSDomain,
				pageSize:  ldapConfig.PageSize,
			}
			ldapClient := ldap.NewClient(ldapConnProvider)
			ldapClient.SetDebug(ldapConfig.DebugLDAP)

			logger.Info("LDAP subsystem initialized")

			// Create AD client
			adClient, err = ldapclient.NewADClient(ldapConfig)
			if err != nil {
				srv.Stop()
				<-errCh
				return fmt.Errorf("failed to create AD client: %w", err)
			}
			defer adClient.Close()

			logger.Infof("Connected to Active Directory: %s", cfg.LDAP.Server)
			adClient.WarmupJoinedDomainLDAPTickets()

			if cfg.Kerberos != nil && cfg.Kerberos.Keytab != "" && cfg.Kerberos.Principal != "" && cfg.Domain.DNSDomain != "" {
				domainCfg := domain.Config{
					DNSDomain:          cfg.Domain.DNSDomain,
					KerberosKeytab:     cfg.Kerberos.Keytab,
					KerberosPrincipal:  cfg.Kerberos.Principal,
					UseTLS:             cfg.LDAP.UseTLS,
					DebugLDAP:          debugLDAP,
					PollInterval:       1 * time.Minute,
				}
				if d, err := domain.New(domainCfg); err != nil {
					logger.Warnf("Domain object disabled: %v", err)
				} else {
					domainObj = d
					if err := domainObj.Start(context.Background(), domainCfg); err != nil {
						logger.Warnf("Domain object start failed: %v", err)
						_ = domainObj.Close()
						domainObj = nil
					} else {
						defer domainObj.Close()
						logger.Infof("Domain object enabled for %s", cfg.Domain.DNSDomain)
					}
				}
			}

			// Optimize DNS servers by discovering and caching domain DCs
			// This improves DNS lookup performance by using domain controllers as DNS servers
			if err := adClient.OptimizeDNSServersForDomain(); err != nil {
				logger.Warnf("Failed to optimize DNS servers: %v", err)
				// Continue anyway - this is not a critical error
			}

			handler := handlers.NewHandlerWithLDAP(adClient, ldapClient, cfg.Domain.Name, cfg.Domain.DNSDomain, cfg.ProtocolVersion, cfg)
			handler.SetDomainObject(domainObj)
			handler.StartBackgroundScanners()
			deferredHandler.SetHandler(handler)

			logger.Info("Server started successfully")
			if err := <-errCh; err != nil {
				return fmt.Errorf("server error: %w", err)
			}
			return nil
		},
	}

	rootCmd.Flags().StringVar(&configPath, "config", "config.yaml", "Path to configuration file")
	rootCmd.Flags().BoolVar(&debugKrb5, "debug-krb5", false, "Enable detailed Kerberos dialog and packet logging")
	rootCmd.Flags().BoolVar(&debugKrb5Cache, "debug-krb5-cache", false, "Enable Kerberos cache hit/miss logging (client/TGT/TGS)")
	rootCmd.Flags().BoolVar(&debugGSSAPI, "debug-gssapi-auth", false, "Enable detailed GSSAPI auth logging (LDAP server/SPN/ticket)")
	rootCmd.Flags().BoolVar(&debugGSSAPISPN, "debug-gssapi-spn-candidates", false, "Log GSSAPI SPN candidates")
	rootCmd.Flags().BoolVar(&debugLDAP, "debug-ldap", false, "Enable LDAP request/response packet logging")
	rootCmd.Flags().BoolVar(&debugSocket, "debug-socket-setup", false, "Enable verbose socket setup logging")
	rootCmd.Flags().BoolVar(&debugSockRq, "debug-socket-req", false, "Enable verbose socket request/response logging")
	rootCmd.Flags().BoolVar(&debugDNSCache, "debug-dns-cache", false, "Enable DNS cache operation logging")
	rootCmd.Flags().BoolVar(&debugDNSLookups, "debug-dns-lookups", false, "Enable DNS lookup debug logging")
	rootCmd.Flags().BoolVar(&debugDNSMgr, "debug-dns-manager", false, "Enable DNS manager tier debugging")
	rootCmd.Flags().BoolVar(&debugDCRouter, "debug-dcrouter", false, "Enable DC router state and action logging")
	rootCmd.Flags().BoolVar(&anonymousRootBind, "ldap-anonymous-root-bind", false, "Allow anonymous LDAP bind override (root context only)")
	rootCmd.Flags().StringVar(&gssapiSPN, "gssapi-spn", "", "Override GSSAPI service SPN (e.g., ldap/host@REALM)")
	rootCmd.Flags().BoolVar(&pprofEnabled, "pprof", false, "Enable pprof HTTP endpoint on localhost")
	rootCmd.Flags().StringVar(&pprofAddr, "pprof-addr", "127.0.0.1:6060", "pprof listen address (localhost recommended)")
	rootCmd.Flags().IntVar(&pprofBlockRate, "pprof-block-rate", 0, "Enable block profiling with runtime.SetBlockProfileRate (0=disabled; e.g. 10000=10us)")
	rootCmd.Flags().IntVar(&pprofMutexFrac, "pprof-mutex-fraction", 0, "Enable mutex profiling with runtime.SetMutexProfileFraction (0=disabled; e.g. 5 profiles ~1/5 of contended mutex events)")

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// mockLDAPConnProvider is a temporary placeholder for LDAP connection provider.
// This will be replaced with actual LDAP connection once handler integration is complete.
type mockLDAPConnProvider struct {
	conn      *ldapv3.Conn // Real LDAP connection when available
	baseDN    string
	domain    string
	dnsDomain string
	pageSize  int
}

func (m *mockLDAPConnProvider) GetConn() *ldapv3.Conn {
	return m.conn
}

func (m *mockLDAPConnProvider) GetBaseDN() string {
	return m.baseDN
}

func (m *mockLDAPConnProvider) GetDomain() string {
	return m.domain
}

func (m *mockLDAPConnProvider) GetDNSDomain() string {
	return m.dnsDomain
}

func (m *mockLDAPConnProvider) GetPageSize() int {
	if m.pageSize <= 0 {
		return 1000
	}
	return m.pageSize
}
