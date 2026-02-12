package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/quark/adbind/pkg/config"
	"github.com/quark/adbind/pkg/handlers"
	"github.com/quark/adbind/pkg/ldapclient"
	"github.com/quark/adbind/pkg/server"
)

const version = "1.0.0"

func main() {
	// Parse command line flags
	configPath := flag.String("config", "config.yaml", "Path to configuration file")
	showVersion := flag.Bool("version", false, "Show version information")
	debugKrb5 := flag.Bool("debug-krb5", false, "Enable detailed Kerberos dialog and packet logging")
	debugGSSAPI := flag.Bool("debug-gssapi-auth", false, "Enable detailed LDAP SASL GSSAPI bind logging")
	debugSocket := flag.Bool("debug-socket-setup", false, "Enable verbose socket setup logging")
	debugSocketReq := flag.Bool("debug-socket-req", false, "Enable verbose socket request/response logging")
	gssapiSPN := flag.String("gssapi-spn", "", "Override GSSAPI service SPN (e.g., ldap/host@REALM)")
	socketChownHelper := flag.String("socket-chown-helper", "", "Setuid helper to chown socket (non-root runtime)")
	flag.Parse()

	if *showVersion {
		log.Printf("adbind version %s", version)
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
	if *socketChownHelper != "" {
		cfg.SocketChownHelper = *socketChownHelper
	}

	// Check for systemd activation first
	listener, usingSystemd, err := server.SystemdListener()
	if err != nil {
		log.Fatalf("Failed to get systemd listener: %v", err)
	}

	// If not using systemd, verify socket path is available
	if !usingSystemd {
		if _, err := os.Stat(cfg.SocketPath); err == nil {
			log.Fatalf("Socket already exists: %s", cfg.SocketPath)
		} else if !os.IsNotExist(err) {
			log.Fatalf("Failed to check socket path: %v", err)
		}

		// Check parent directory is writable
		parentDir := filepath.Dir(cfg.SocketPath)
		info, err := os.Stat(parentDir)
		if err != nil {
			if os.IsNotExist(err) && os.Geteuid() != 0 {
				log.Fatalf("Socket parent directory does not exist: %s\nRun as root or create directory with: sudo mkdir -p -m 0775 %s && sudo chgrp %d %s", parentDir, parentDir, os.Getgid(), parentDir)
			}
			log.Fatalf("Failed to check socket parent directory: %v", err)
		}

		// For non-root users, verify write access
		if os.Geteuid() != 0 {
			// Check if directory is writable by current user (W_OK = 2)
			if syscall.Access(parentDir, 2) != nil {
				stat, ok := info.Sys().(*syscall.Stat_t)
				mode := info.Mode().Perm()
				
				if ok && stat.Gid == 0 && mode == 0775 {
					gid := os.Getgid()
					log.Fatalf("Socket parent directory %s is not writable by current user\nDirectory has mode 0775 and group root\nFix with: sudo chgrp %d %s", parentDir, gid, parentDir)
				} else if ok {
					uid := os.Getuid()
					gid := os.Getgid()
					log.Fatalf("Socket parent directory %s is not writable by current user\nCurrent: owner=%d group=%d mode=%04o\nFix with: sudo chown %d:%d %s && sudo chmod 0775 %s", 
						parentDir, stat.Uid, stat.Gid, mode, uid, gid, parentDir, parentDir)
				} else {
					log.Fatalf("Socket parent directory %s is not writable by current user\nFix with: sudo chmod 0775 %s", parentDir, parentDir)
				}
			}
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
	handler := handlers.NewHandler(adClient, cfg.Domain.Name, cfg.Domain.DNSDomain, cfg.ProtocolVersion)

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
	if cfg.SocketChownHelper != "" {
		srv.SetSocketChownHelper(cfg.SocketChownHelper)
	}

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
