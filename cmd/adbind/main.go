package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/handlers"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/server"
)

var version = "v0.1.0+dev"

func printUsage() {
	fmt.Fprintf(os.Stderr, `
adbind - Active Directory winbindd Protocol Handler
Version: %s

USAGE:
	adbind [options]

DESCRIPTION:
	adbind is a standalone implementation of the Samba winbindd protocol,
	enabling Active Directory user/group lookups without requiring Samba.
	It listens on a Unix domain socket and responds to winbindd client
	requests, providing authentication and directory services.

OPTIONS:
	-config FILE
				Path to configuration file (YAML format)
				Default: config.yaml

	-version
				Display version information and exit

	-help, -h
				Display this help message and exit

KERBEROS/GSSAPI OPTIONS:
	-gssapi-spn SPN
				Override GSSAPI service SPN for Kerberos authentication
				Example: ldap/hostname@REALM.COM
				Note: If not set, automatically determined from config

DEBUG OPTIONS (for troubleshooting):
	-debug-krb5
				Enable detailed Kerberos dialog and packet logging
				Shows low-level Kerberos 5 authentication details

	-debug-gssapi-auth
				Enable detailed LDAP SASL GSSAPI bind logging
				Shows GSSAPI authentication handshake details

	-debug-socket-setup
				Enable verbose socket setup logging
				Shows socket creation and initialization steps

	-debug-socket-req
				Enable verbose socket request/response logging
				Shows all winbindd protocol requests and responses

EXAMPLES:

	# Run with default configuration
	adbind

	# Run with custom config file
	adbind -config /etc/adbind/config.yaml

	# Run with Kerberos debugging
	adbind -debug-krb5 -debug-gssapi-auth

	# Run with all debugging enabled
	adbind -debug-socket-setup -debug-socket-req

CONFIGURATION:
	Configuration is loaded from config.yaml (or specified via -config).
	Settings include:
	- Domain configuration (NetBIOS name, DNS domain)
	- LDAP server connection details
	- Authentication method (password or Kerberos)
	- Protocol version (32 or 33)
	- Debug options

SIGNALS:
	SIGTERM, SIGINT - Graceful shutdown with cleanup

ENVIRONMENT:
	By default, adbind uses systemd socket activation if available,
	otherwise creates a Unix domain socket at the path specified
	in the configuration file (typically /run/samba/winbindd/pipe).

For more information, visit: https://github.com/otuschhoff/adbind

`, version)
}

func main() {
	// Check for help flags before flag parsing (to override flag package's default -h)
	for _, arg := range os.Args[1:] {
		if arg == "-help" || arg == "--help" {
			printUsage()
			os.Exit(0)
		}
		// Stop at non-flag arguments
		if !strings.HasPrefix(arg, "-") {
			break
		}
	}

	// Parse command line flags
	// Create custom FlagSet without the built-in help flag
	fs := flag.NewFlagSet("adbind", flag.ContinueOnError)
	fs.Usage = func() {
		printUsage()
	}
	configPath := fs.String("config", "config.yaml", "Path to configuration file")
	showVersion := fs.Bool("version", false, "Show version information")
	debugKrb5 := fs.Bool("debug-krb5", false, "Enable detailed Kerberos dialog and packet logging")
	debugGSSAPI := fs.Bool("debug-gssapi-auth", false, "Enable detailed LDAP SASL GSSAPI bind logging")
	debugSocket := fs.Bool("debug-socket-setup", false, "Enable verbose socket setup logging")
	debugSocketReq := fs.Bool("debug-socket-req", false, "Enable verbose socket request/response logging")
	gssapiSPN := fs.String("gssapi-spn", "", "Override GSSAPI service SPN (e.g., ldap/host@REALM)")
	err := fs.Parse(os.Args[1:])
	if err != nil {
		printUsage()
		os.Exit(1)
	}

	if *showVersion {
		fmt.Printf("adbind version %s\n", version)
		os.Exit(0)
	}


	// Load configuration
	log.Printf("Loading configuration from: %s", *configPath)
	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	// Validate configuration
	if err := cfg.Validate(); err != nil {
		log.Fatalf("Invalid configuration: %v", err)
	}

	log.Printf("Starting adbind version %s", version)
	log.Printf("Domain: %s (%s)", cfg.Domain.Name, cfg.Domain.DNSDomain)
	log.Printf("Socket path: %s", cfg.SocketPath)

	// Check for systemd activation first
	listener, usingSystemd, err := server.SystemdListener()
	if err != nil {
		log.Fatalf("Failed to get systemd listener: %v", err)
	}

	// If not using systemd, verify socket doesn't already exist
	if !usingSystemd {
		if _, err := os.Stat(cfg.SocketPath); err == nil {
			log.Fatalf("Socket already exists: %s", cfg.SocketPath)
		} else if !os.IsNotExist(err) {
			log.Fatalf("Failed to check socket path: %v", err)
		}
	}

	// Create LDAP client
	ldapConfig := ldapclient.Config{
		Server:       cfg.LDAP.Server,
		BindDN:       cfg.LDAP.BindDN,
		BindPassword: cfg.LDAP.BindPassword,
		BaseDN:       cfg.LDAP.BaseDN,
		UseTLS:       cfg.LDAP.UseTLS,
		Domain:       cfg.Domain.Name,
		DNSDomain:    cfg.Domain.DNSDomain,
		PageSize:     cfg.LDAP.PageSize,
		DebugKrb5:    *debugKrb5,
		DebugGSSAPI:  *debugGSSAPI,
	}

	// Add Kerberos config if present
	if cfg.Kerberos != nil {
		if *gssapiSPN != "" {
			cfg.Kerberos.ServiceSPN = *gssapiSPN
		}
		ldapConfig.KerberosKeytab = cfg.Kerberos.Keytab
		ldapConfig.KerberosPrincipal = cfg.Kerberos.Principal
		ldapConfig.KerberosServiceSPN = cfg.Kerberos.ServiceSPN
		log.Printf("Using Kerberos authentication with principal: %s", cfg.Kerberos.Principal)
		if cfg.Kerberos.ServiceSPN != "" {
			log.Printf("Using GSSAPI service SPN override: %s", cfg.Kerberos.ServiceSPN)
		}
	}

	adClient, err := ldapclient.NewADClient(ldapConfig)
	if err != nil {
		log.Fatalf("Failed to create AD client: %v", err)
	}
	defer adClient.Close()

	log.Printf("Connected to Active Directory: %s", cfg.LDAP.Server)

	// Create request handler
	handler := handlers.NewHandler(adClient, cfg.Domain.Name, cfg.Domain.DNSDomain, cfg.ProtocolVersion, cfg)

	// Create Unix socket server
	var srv *server.Server
	if usingSystemd {
		srv, err = server.NewServerWithListener(cfg.SocketPath, handler, listener)
	} else {
		srv, err = server.NewServer(cfg.SocketPath, handler)
	}
	if err != nil {
		log.Fatalf("Failed to create server: %v", err)
	}
	srv.SetDebugSocketSetup(*debugSocket)
	srv.SetDebugSocketRequests(*debugSocketReq)

	// Handle shutdown signals
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-sigChan
		log.Println("Shutting down...")
		srv.Stop()
		adClient.Close()
		os.Exit(0)
	}()

	// Start server (blocking)
	log.Printf("Server started successfully")
	if err := srv.Start(); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}
