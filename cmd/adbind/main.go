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
	"strings"
	"syscall"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/handlers"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/server"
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
		debugLDAPCache    bool
		debugKrb5Cache    bool
		anonymousRootBind bool
		gssapiSPN         string
		pprofEnabled      bool
		pprofAddr         string
		pprofBlockRate    int
		pprofMutexFrac    int
		logFile           string
		logFileAutoSuffix bool
		noLDAPAutoRefresh bool
		flushLDAPCache    bool
		flushDNSCache     bool
		flushCache        bool
		logCallDuration   bool
		logCallStats      bool
		logCallStatsIntvl int
		logDCStats        bool
		logDCStatsIntvl   int
		dnsFallback       string
		recordSocketDir   string
	)

	rootCmd := &cobra.Command{
		Use:           "adbind",
		Short:         "Active Directory winbindd protocol handler",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version,
		RunE: func(cmd *cobra.Command, args []string) error {
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := krb5.DefaultService().Shutdown(ctx); err != nil {
					log.Printf("Kerberos resource drain failed: %v", err)
				}
			}()
			if flushCache {
				flushLDAPCache = true
				flushDNSCache = true
			}

			// Initialize logger with debug flag
			debugEnabled := debugKrb5 || debugKrb5Cache || debugGSSAPI || debugGSSAPISPN || debugLDAP || debugLDAPCache || debugSocket || debugSockRq || debugDNSCache || debugDNSLookups || debugDNSMgr || debugDCRouter
			if err := logging.InitWithOptions(logging.Options{
				Debug:          debugEnabled,
				MirrorFilePath: logFile,
				AutoSuffixFile: logFileAutoSuffix,
			}); err != nil {
				log.Printf("Warning: failed to initialize systemd journal logger: %v", err)
			}
			logger := logging.Default()
			if mirrorPath := logger.MirrorFilePath(); mirrorPath != "" {
				logger.Infof("Log mirroring enabled: %s", mirrorPath)
			}
			ldapcache.SetDebug(debugLDAPCache)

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

			effectiveDNSFallback := strings.TrimSpace(dnsFallback)
			if effectiveDNSFallback == "" {
				effectiveDNSFallback = strings.TrimSpace(cfg.DNSCache.DNSFallback)
			}

			if store, err := persist.InitializeGlobal(""); err != nil {
				logger.Warnf("Persistent cache disabled: %v", err)
			} else {
				logger.Infof("Persistent cache enabled at %s", store.Dir())
				if flushLDAPCache {
					if err := ldapcache.FlushAll(); err != nil {
						logger.Warnf("Failed to flush LDAP cache at startup: %v", err)
					} else {
						logger.Infof("Flushed LDAP object cache at startup")
					}
					if err := store.DeletePrefix("domain:idx:"); err != nil {
						logger.Warnf("Failed to flush domain index cache at startup: %v", err)
					} else {
						logger.Infof("Flushed domain index cache at startup")
					}
				}
				if flushDNSCache {
					if err := dns.FlushPersistentCaches(store); err != nil {
						logger.Warnf("Failed to flush DNS cache at startup: %v", err)
					} else {
						logger.Infof("Flushed DNS cache at startup")
					}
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
			if logDCStats {
				go stats.StartPeriodicDCStatsLoggerWithInterval(time.Duration(logDCStatsIntvl)*time.Second, statsStop)
			}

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
				HomeDirBasePath:          cfg.LDAP.HomeDirBase,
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
			var domainObj *domain.Domain
			var domainErr error
			domainObj, domainErr = domain.StartFromApp(context.Background(), cfg, domain.BootstrapOptions{
				DebugLDAP:            debugLDAP,
				DebugKrb5:            debugKrb5,
				DebugKrb5Cache:       debugKrb5Cache,
				DebugGSSAPI:          debugGSSAPI,
				DebugGSSAPISPN:       debugGSSAPISPN,
				DebugDNSCache:        debugDNSCache,
				DebugDNSLookups:      debugDNSLookups,
				DebugDNSMgr:          debugDNSMgr,
				DebugDCRouter:        debugDCRouter,
				PollInterval:         1 * time.Minute,
				NoLDAPAutoRefresh:    noLDAPAutoRefresh,
				DNSBootstrapFallback: effectiveDNSFallback,
			})
			if domainErr != nil {
				logger.Warnf("Domain object disabled: %v", domainErr)
			}
			if domainObj != nil {
				defer domainObj.Close()
				logger.Infof("Domain object enabled for %s", domainObj.DNSDomain())
			}

			deferredHandler := server.NewDeferredHandler()
			var srv *server.Server
			if usingSystemd {
				srv, err = server.NewServerWithListenerAndLimits(cfg.SocketPath, deferredHandler, listener, cfg.ServiceLimits)
			} else {
				srv, err = server.NewServerWithLimits(cfg.SocketPath, deferredHandler, cfg.ServiceLimits)
			}
			if err != nil {
				return fmt.Errorf("failed to create server: %w", err)
			}
			srv.SetDebugSocketSetup(debugSocket)
			srv.SetDebugSocketRequests(debugSockRq)
			if err := srv.SetRecordSocketDir(recordSocketDir); err != nil {
				return fmt.Errorf("failed to initialize socket recording: %w", err)
			}
			if strings.TrimSpace(recordSocketDir) != "" {
				logger.Infof("Socket conversation recording enabled: %s", recordSocketDir)
			}

			if debugDNSCache {
				logger.Info("DNS cache debugging enabled")
			}
			if debugKrb5Cache {
				logger.Info("Kerberos cache debugging enabled")
			}
			if debugLDAPCache {
				logger.Info("LDAP cache debugging enabled")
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
			go func() {
				<-sigChan
				logger.Info("Shutting down...")
				srv.Stop()
				if adClient != nil {
					adClient.Close()
				}
				if domainObj != nil {
					_ = domainObj.Close()
				}
				_ = persist.CloseGlobal()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				if err := krb5.DefaultService().Shutdown(ctx); err != nil {
					logger.Warnf("Kerberos resource drain failed: %v", err)
				}
				cancel()
				os.Exit(0)
			}()

			// Create AD client
			adClient, err = ldapclient.NewADClient(ldapConfig)
			if err != nil {
				srv.Stop()
				<-errCh
				return fmt.Errorf("failed to create AD client: %w", err)
			}
			defer adClient.Close()

			logger.Infof("Connected to Active Directory: %s", cfg.LDAP.Server)

			handler := handlers.NewHandler(adClient, cfg.Domain.Name, cfg.Domain.DNSDomain, cfg.ProtocolVersion, cfg)
			handler.SetDomainObject(domainObj)
			handler.SetLogCallDuration(logCallDuration)
			handler.SetLogCallStats(logCallStats, time.Duration(logCallStatsIntvl)*time.Second)
			deferredHandler.SetHandler(handler)

			logger.Info("Server started successfully")
			if err := <-errCh; err != nil {
				return fmt.Errorf("server error: %w", err)
			}
			return nil
		},
	}

	rootCmd.Flags().StringVar(&configPath, "config", "config.yaml", "Path to configuration file")
	rootCmd.Flags().BoolVar(&debugKrb5, "debug-krb5", false, "Log Kerberos exchange metadata (no keys or token payloads)")
	rootCmd.Flags().BoolVar(&debugKrb5Cache, "debug-krb5-cache", false, "Enable Kerberos cache hit/miss logging (client/TGT/TGS)")
	rootCmd.Flags().BoolVar(&debugGSSAPI, "debug-gssapi-auth", false, "Enable detailed GSSAPI auth logging (LDAP server/SPN/ticket)")
	rootCmd.Flags().BoolVar(&debugGSSAPISPN, "debug-gssapi-spn-candidates", false, "Log GSSAPI SPN candidates")
	rootCmd.Flags().BoolVar(&debugLDAP, "debug-ldap", false, "Record bounded LDAP timing/direction/length metadata (no payloads)")
	rootCmd.Flags().BoolVar(&debugLDAPCache, "debug-ldap-cache", false, "Enable LDAP cache read/write/miss logging")
	rootCmd.Flags().BoolVar(&noLDAPAutoRefresh, "no-ldap-auto-refresh", false, "Disable background LDAP object auto-refresh from DCs")
	rootCmd.Flags().BoolVar(&flushLDAPCache, "flush-ldap-cache", false, "Flush LDAP cache at startup")
	rootCmd.Flags().BoolVar(&flushDNSCache, "flush-dns-cache", false, "Flush DNS cache at startup")
	rootCmd.Flags().BoolVar(&flushCache, "flush-cache", false, "Flush all caches at startup")
	rootCmd.Flags().BoolVar(&logCallDuration, "log-call-duration", false, "Append call duration breakdown (total/cache/ldap) to response logs")
	rootCmd.Flags().BoolVar(&logCallStats, "log-wb-stats", false, "Periodically print per-command call count and avg durations (total/cache/ldap)")
	rootCmd.Flags().IntVar(&logCallStatsIntvl, "log-wb-stats-interval", 60, "Winbind stats print interval in seconds")
	rootCmd.Flags().BoolVar(&logDCStats, "log-dc-stats", false, "Periodically print per-DC operation stats (TCP/KRB/DNS/LDAP)")
	rootCmd.Flags().IntVar(&logDCStatsIntvl, "log-dc-stats-interval", 60, "DC stats print interval in seconds")
	rootCmd.Flags().BoolVar(&logCallStats, "log-call-stats", false, "Deprecated: use --log-wb-stats")
	_ = rootCmd.Flags().MarkDeprecated("log-call-stats", "use --log-wb-stats instead")
	rootCmd.Flags().IntVar(&logCallStatsIntvl, "log-call-stats-interval", 60, "Deprecated: use --log-wb-stats-interval")
	_ = rootCmd.Flags().MarkDeprecated("log-call-stats-interval", "use --log-wb-stats-interval instead")
	rootCmd.Flags().BoolVar(&debugSocket, "debug-socket-setup", false, "Enable verbose socket setup logging")
	rootCmd.Flags().BoolVar(&debugSockRq, "debug-socket-req", false, "Enable verbose socket request/response logging")
	rootCmd.Flags().StringVar(&recordSocketDir, "record-socket", "", "Record bounded socket metadata in a private directory (no payloads)")
	rootCmd.Flags().BoolVar(&debugDNSCache, "debug-dns-cache", false, "Enable DNS cache operation logging")
	rootCmd.Flags().BoolVar(&debugDNSLookups, "debug-dns-lookups", false, "Enable DNS lookup debug logging")
	rootCmd.Flags().BoolVar(&debugDNSMgr, "debug-dns-manager", false, "Enable DNS manager tier debugging")
	rootCmd.Flags().BoolVar(&debugDCRouter, "debug-dcrouter", false, "Enable DC router state and action logging")
	rootCmd.Flags().BoolVar(&anonymousRootBind, "ldap-anonymous-root-bind", false, "Allow anonymous LDAP bind override (root context only)")
	rootCmd.Flags().StringVar(&gssapiSPN, "gssapi-spn", "", "Override GSSAPI service SPN (e.g., ldap/host@REALM)")
	rootCmd.Flags().StringVar(&dnsFallback, "dns-fallback", "", "DNS bootstrap fallback server IP used when cache and /etc/resolv.conf are unusable")
	rootCmd.Flags().BoolVar(&pprofEnabled, "pprof", false, "Enable pprof HTTP endpoint on localhost")
	rootCmd.Flags().StringVar(&pprofAddr, "pprof-addr", "127.0.0.1:6060", "pprof listen address (localhost recommended)")
	rootCmd.Flags().IntVar(&pprofBlockRate, "pprof-block-rate", 0, "Enable block profiling with runtime.SetBlockProfileRate (0=disabled; e.g. 10000=10us)")
	rootCmd.Flags().IntVar(&pprofMutexFrac, "pprof-mutex-fraction", 0, "Enable mutex profiling with runtime.SetMutexProfileFraction (0=disabled; e.g. 5 profiles ~1/5 of contended mutex events)")
	rootCmd.Flags().StringVar(&logFile, "log-file", "", "Mirror all logs to a file path (append mode)")
	rootCmd.Flags().BoolVar(&logFileAutoSuffix, "log-file-auto-suffix", false, "Auto-suffix --log-file with adbind start timestamp (YYYYMMDD-HHMMSS)")

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
