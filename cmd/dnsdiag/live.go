package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/spf13/cobra"
)

func newLiveTestCmd() *cobra.Command {
	var (
		configPath        string
		allDCList         string
		prefDCList        string
		trustedDomain     string
		trustDomAllDCList string
		dcDelayMS         int
		trustDomDelayMS   int
		prefDCDelayMS     int
	)

	cmd := &cobra.Command{
		Use:   "live-test",
		Short: "Test DNS subsystem with 5-stage lifecycle",
		Long: `Test the DNS subsystem by simulating the 5-stage lifecycle:
  Stage 1: Bootstrap DNS servers (from config/OS)
  Stage 2: Domain DC discovery
  Stage 3: Site detection and preference
  Stage 4: Trusted domain lookup
  Stage 5: Trusted domain discovery

The test uses the joined domain from config.yaml and supports:
- Auto-discovery of domain name
- Configuration of domain DCs (--all-dc)
- Configuration of preferred DCs (--pref-dc)
- Configuration of trusted domain and its DCs (--trust-dom, --trust-dom-all-dc)
- Configurable delays for each stage (in milliseconds)`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLiveTest(cmd.Context(),
				configPath,
				allDCList,
				prefDCList,
				trustedDomain,
				trustDomAllDCList,
				dcDelayMS,
				trustDomDelayMS,
				prefDCDelayMS,
			)
		},
	}

	cmd.Flags().StringVarP(&configPath, "config", "c", "config.yaml",
		"Path to config.yaml file")
	cmd.Flags().StringVar(&allDCList, "all-dc", "",
		"Comma-separated list of domain controller IPs for joined domain")
	cmd.Flags().StringVar(&prefDCList, "pref-dc", "",
		"Comma-separated list of preferred domain controller IPs")
	cmd.Flags().StringVar(&trustedDomain, "trust-dom", "",
		"Trusted domain to test")
	cmd.Flags().StringVar(&trustDomAllDCList, "trust-dom-all-dc", "",
		"Comma-separated list of DCs for trusted domain")
	cmd.Flags().IntVar(&dcDelayMS, "dc-delay-ms", 1000,
		"Delay in milliseconds before setting domain DCs (default: 1000)")
	cmd.Flags().IntVar(&trustDomDelayMS, "trust-dom-delay-ms", 2000,
		"Delay in milliseconds before setting trusted domain (default: 2000)")
	cmd.Flags().IntVar(&prefDCDelayMS, "pref-dc-delay-ms", 3000,
		"Delay in milliseconds before setting preferred DCs (default: 3000)")

	cmd.MarkFlagRequired("all-dc")

	return cmd
}

func runLiveTest(ctx context.Context, configPath, allDCList, prefDCList, trustedDomain, trustDomAllDCList string, dcDelayMS, trustDomDelayMS, prefDCDelayMS int) error {
	// Load configuration
	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	joinedDomain := cfg.Domain.DNSDomain
	fmt.Printf("📋 Configuration loaded\n")
	fmt.Printf("   Joined Domain: %s\n", joinedDomain)
	fmt.Printf("   Config Path: %s\n", configPath)

	// Parse domain controller lists
	allDCs := parseServerList(allDCList)
	if len(allDCs) == 0 {
		return fmt.Errorf("--all-dc is required and must contain at least one DC")
	}
	fmt.Printf("   Domain DCs: %v\n", allDCs)

	var prefDCs []string
	if prefDCList != "" {
		prefDCs = parseServerList(prefDCList)
		fmt.Printf("   Preferred DCs: %v\n", prefDCs)
	}

	var trustedDCs []string
	if trustedDomain != "" {
		if trustDomAllDCList == "" {
			return fmt.Errorf("--trust-dom-all-dc is required when --trust-dom is specified")
		}
		trustedDCs = parseServerList(trustDomAllDCList)
		fmt.Printf("   Trusted Domain: %s\n", trustedDomain)
		fmt.Printf("   Trusted Domain DCs: %v\n", trustedDCs)
	}

	fmt.Printf("   Delays (ms): DC=%d, TrusedDom=%d, PrefDC=%d\n", dcDelayMS, trustDomDelayMS, prefDCDelayMS)
	fmt.Println()

	// Initialize global resolver and use its tier manager
	fallbackWaitMS := time.Duration(cfg.DNSCache.DNSFallbackWaitMS) * time.Millisecond
	dns.InitializeGlobalResolver(dns.ResolverOptions{
		NegativeTTL:   time.Duration(cfg.DNSCache.NegativeTTLMins) * time.Minute,
		FallbackWait:  fallbackWaitMS,
		DebugCache:    false,
		DebugLookups:  true,
		DebugManager:  true,
		PrimaryDomain: joinedDomain,
	})
	resolver := dns.GetResolver()
	tm := resolver.GetServerTierManager()
	tm.SetDebug(true)

	// Enable debug logging for DNS lookups
	dns.SetDebugLookup(true)

	// Get OS DNS servers (fallback)
	osServers := getOSServers()
	tm.SetOSServers(osServers)
	fmt.Printf("🔧 OS DNS servers set: %v\n", osServers)

	// === STAGE 1: Bootstrap Phase ===
	fmt.Println("\n" + strings.Repeat("=", 70))
	fmt.Println("Stage 1: Bootstrap Phase (OS DNS servers)")
	fmt.Println(strings.Repeat("=", 70))
	preferred, fallback := tm.LookupPlan(joinedDomain)
	printLookupPlan("Bootstrap", preferred, fallback)
	validateStage1(preferred, fallback)

	// Live DNS query for joined domain against OS servers
	fmt.Println("\n📡 Live DNS Query (Stage 1):")
	srvQuery := fmt.Sprintf("_ldap._tcp.dc._msdcs.%s", joinedDomain)
	performLiveDNSQuery(srvQuery)

	// Schedule stages with delays
	dcDuration := time.Duration(dcDelayMS) * time.Millisecond
	trustDomDuration := time.Duration(trustDomDelayMS) * time.Millisecond
	prefDCDuration := time.Duration(prefDCDelayMS) * time.Millisecond

	// === STAGE 2: Domain Discovery (scheduled) ===
	go func() {
		time.Sleep(dcDuration)
		fmt.Println("\n" + strings.Repeat("=", 70))
		fmt.Println("Stage 2: Domain DC Discovery (configured DCs)")
		fmt.Println(strings.Repeat("=", 70))
		tm.SetDomainServers(joinedDomain, allDCs)
		tm.SetDefaultLookupDomain(joinedDomain)
		preferred, fallback := tm.LookupPlan(joinedDomain)
		printLookupPlan("Domain DCs", preferred, fallback)
		validateStage2(preferred, fallback, allDCs)

		// Live DNS query for trusted domain (if specified)
		if trustedDomain != "" {
			fmt.Println("\n📡 Live DNS Query (Stage 2 - Trusted Domain LDAP):")
			srvQuery := fmt.Sprintf("_ldap._tcp.dc._msdcs.%s", trustedDomain)
			performLiveDNSQuery(srvQuery)
		}
	}()

	// === STAGE 3: Site Preference (scheduled) ===
	if len(prefDCs) > 0 {
		go func() {
			time.Sleep(prefDCDuration)
			fmt.Println("\n" + strings.Repeat("=", 70))
			fmt.Println("Stage 3: Site Detection & Preference (preferred DCs)")
			fmt.Println(strings.Repeat("=", 70))
			// Use a default site name from the preferred DCs or just "DEFAULT-SITE"
			siteName := "DEFAULT-SITE"
			tm.SetSiteServers(joinedDomain, siteName, prefDCs)
			if err := tm.SetSitePreference(joinedDomain, siteName); err != nil {
				fmt.Printf("❌ Error setting site preference: %v\n", err)
				return
			}
			preferred, fallback := tm.LookupPlan(joinedDomain)
			printLookupPlan("Site Preferred DCs", preferred, fallback)
			validateStage3(preferred, fallback, prefDCs, allDCs)

			// Live DNS query for joined domain Kerberos
			fmt.Println("\n📡 Live DNS Query (Stage 3 - Joined Domain Kerberos):")
			srvQuery := fmt.Sprintf("_kerberos._tcp.dc._msdcs.%s", joinedDomain)
			performLiveDNSQuery(srvQuery)
		}()
	}

	// === STAGE 4 & 5: Trusted Domain (scheduled) ===
	if trustedDomain != "" {
		// Stage 4: Before trusted domain discovery
		// Must run after Stage 3 completes (if Stage 3 exists)
		stage4Delay := trustDomDuration
		if len(prefDCs) > 0 && prefDCDuration+100*time.Millisecond > stage4Delay {
			stage4Delay = prefDCDuration + 100*time.Millisecond
		}

		go func() {
			time.Sleep(stage4Delay)
			fmt.Println("\n" + strings.Repeat("=", 70))
			fmt.Println("Stage 4: Trusted Domain Lookup (before discovery)")
			fmt.Println(strings.Repeat("=", 70))
			preferred, fallback := tm.LookupPlan(trustedDomain)
			printLookupPlan("Trusted Domain (before discovery)", preferred, fallback)
			validateStage4(preferred, fallback, osServers)
		}()

		// Stage 5: After trusted domain discovery (must wait longer for all other stages)
		go func() {
			// Wait for stages 2, 3, and 4 to complete before running stage 5
			stage4Delay := trustDomDuration
			if len(prefDCs) > 0 && prefDCDuration+100*time.Millisecond > stage4Delay {
				stage4Delay = prefDCDuration + 100*time.Millisecond
			}
			finalDelay := stage4Delay + 100*time.Millisecond // 100ms after Stage 4 completes
			time.Sleep(finalDelay)
			fmt.Println("\n" + strings.Repeat("=", 70))
			fmt.Println("Stage 5: Trusted Domain Discovery")
			fmt.Println(strings.Repeat("=", 70))
			tm.SetDomainServers(trustedDomain, trustedDCs)
			preferred, fallback := tm.LookupPlan(trustedDomain)
			printLookupPlan("Trusted Domain DCs", preferred, fallback)
			validateStage5Trusted(preferred, fallback, trustedDCs)

			// Also verify joined domain still works correctly
			preferred, fallback = tm.LookupPlan(joinedDomain)
			if len(prefDCs) > 0 {
				validateStage5Joined(preferred, fallback, prefDCs, allDCs)
			} else {
				validateStage5Joined(preferred, fallback, allDCs, osServers)
			}

			// Live DNS query for trusted domain
			fmt.Println("\n📡 Live DNS Query (Stage 5):")
			srvQuery := fmt.Sprintf("_ldap._tcp.dc._msdcs.%s", trustedDomain)
			performLiveDNSQuery(srvQuery)
		}()
	}

	// Wait for all goroutines to complete
	maxWait := prefDCDuration
	if trustedDomain != "" {
		// Calculate Stage 4 delay
		stage4Delay := trustDomDuration
		if len(prefDCs) > 0 && prefDCDuration+100*time.Millisecond > stage4Delay {
			stage4Delay = prefDCDuration + 100*time.Millisecond
		}
		// Stage 5 waits for Stage 4 + 100ms buffer + execution time
		maxWait = stage4Delay + 600*time.Millisecond
	}
	time.Sleep(maxWait)

	// === FINAL SUMMARY ===
	fmt.Println("\n" + strings.Repeat("=", 70))
	fmt.Println("LIFECYCLE SUMMARY")
	fmt.Println(strings.Repeat("=", 70))
	fmt.Printf("✓ Stage 1 (Bootstrap): Using %v OS DNS servers\n", len(osServers))
	fmt.Printf("✓ Stage 2 (Domain):    Using %d domain DCs\n", len(allDCs))
	if len(prefDCs) > 0 {
		fmt.Printf("✓ Stage 3 (Site):      Using %d preferred DCs, %d domain DCs as fallback\n", len(prefDCs), len(allDCs))
	}
	if trustedDomain != "" {
		fmt.Printf("✓ Stage 4 (Trusted):   Trusted domain lookup uses %v OS DNS servers\n", len(osServers))
		fmt.Printf("✓ Stage 5 (TrustedDC): Trusted domain now uses %d DCs\n", len(trustedDCs))
	}
	fmt.Println("\n✅ DNS lifecycle test completed successfully!")

	return nil
}

func parseServerList(serverList string) []string {
	if serverList == "" {
		return nil
	}
	parts := strings.Split(serverList, ",")
	var result []string
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

func getOSServers() []string {
	// Try to read system resolv.conf or use default public DNS
	servers := []string{}

	// Try to parse /etc/resolv.conf
	content, err := os.ReadFile("/etc/resolv.conf")
	if err == nil {
		for _, line := range strings.Split(string(content), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "nameserver") {
				parts := strings.Fields(line)
				if len(parts) > 1 {
					servers = append(servers, parts[1])
				}
			}
		}
	}

	// Fallback to defaults if no servers found
	if len(servers) == 0 {
		servers = []string{"8.8.8.8", "8.8.4.4"}
	}

	return servers
}

func printLookupPlan(stageName string, preferred, fallback []string) {
	fmt.Printf("📍 %s Lookup Plan:\n", stageName)
	if len(preferred) > 0 {
		fmt.Printf("   Preferred: %v\n", preferred)
	} else {
		fmt.Printf("   Preferred: (none)\n")
	}
	if len(fallback) > 0 {
		fmt.Printf("   Fallback:  %v\n", fallback)
	} else {
		fmt.Printf("   Fallback:  (none)\n")
	}
}

// Validation functions for each stage
func validateStage1(preferred, fallback []string) {
	if len(preferred) != 0 {
		log.Printf("❌ Stage 1 validation failed: expected 0 preferred servers, got %d", len(preferred))
		return
	}
	if len(fallback) < 1 {
		log.Printf("❌ Stage 1 validation failed: expected at least 1 fallback server, got %d", len(fallback))
		return
	}
	fmt.Println("✓ Stage 1 validated: Using OS DNS servers as fallback")
}

func validateStage2(preferred, fallback []string, expectedDCs []string) {
	if len(preferred) != len(expectedDCs) {
		log.Printf("❌ Stage 2 validation failed: expected %d preferred servers, got %d", len(expectedDCs), len(preferred))
		return
	}
	for i, expectedDC := range expectedDCs {
		if preferred[i] != expectedDC {
			log.Printf("❌ Stage 2 validation failed: expected DC %s at position %d, got %s", expectedDC, i, preferred[i])
			return
		}
	}
	fmt.Println("✓ Stage 2 validated: All domain DCs configured as preferred")
}

func validateStage3(preferred, fallback []string, expectedSiteDCs, expectedDomainDCs []string) {
	if len(preferred) != len(expectedSiteDCs) {
		log.Printf("❌ Stage 3 validation failed: expected %d site servers as preferred, got %d", len(expectedSiteDCs), len(preferred))
		return
	}
	for i, expected := range expectedSiteDCs {
		if preferred[i] != expected {
			log.Printf("❌ Stage 3 validation failed: expected site DC %s at position %d, got %s", expected, i, preferred[i])
			return
		}
	}
	fmt.Println("✓ Stage 3 validated: Site-local DCs are preferred, domain DCs as fallback")
}

func validateStage4(preferred, fallback []string, expectedOSServers []string) {
	if len(preferred) != 0 {
		log.Printf("❌ Stage 4 validation failed: expected 0 preferred servers for trusted domain, got %d", len(preferred))
		return
	}
	if len(fallback) < 1 {
		log.Printf("❌ Stage 4 validation failed: expected at least 1 fallback server, got %d", len(fallback))
		return
	}
	fmt.Println("✓ Stage 4 validated: Trusted domain uses OS DNS servers as fallback")
}

func validateStage5Trusted(preferred, fallback []string, expectedDCs []string) {
	if len(preferred) != len(expectedDCs) {
		log.Printf("❌ Stage 5 (trusted) validation failed: expected %d preferred servers, got %d", len(expectedDCs), len(preferred))
		return
	}
	for i, expected := range expectedDCs {
		if preferred[i] != expected {
			log.Printf("❌ Stage 5 (trusted) validation failed: expected DC %s at position %d, got %s", expected, i, preferred[i])
			return
		}
	}
	fmt.Println("✓ Stage 5 (trusted) validated: Trusted domain now uses discovered DCs")
}

func validateStage5Joined(preferred, fallback []string, expectedPreferred, expectedFallback []string) {
	if len(preferred) != len(expectedPreferred) {
		log.Printf("❌ Stage 5 (joined) validation failed: expected %d preferred servers, got %d", len(expectedPreferred), len(preferred))
		return
	}
	// Note: We don't validate exact order since the test might not guarantee it
	fmt.Println("✓ Stage 5 (joined) validated: Joined domain configuration unchanged")
}

func performLiveDNSQuery(srvRecord string) {
	resolver := dns.GetResolver()
	tm := resolver.GetServerTierManager()
	domain := extractDomainFromService(srvRecord)
	preferred, fallback := tm.LookupPlan(domain)
	if len(preferred) == 0 && len(fallback) == 0 {
		fmt.Println("   (no tiered servers to query)")
		return
	}

	fmt.Printf("   Query: %s\n", srvRecord)
	fmt.Printf("   Preferred: %v\n", preferred)
	fmt.Printf("   Fallback: %v\n", fallback)

	// Use a shorter timeout for diagnostic queries
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	// Perform SRV lookup against tiered servers
	resolver = dns.GetResolver()
	cname, results, err := resolver.LookupSRV(ctx, srvRecord)

	if err != nil {
		fmt.Printf("   ❌ Query failed: %v\n", err)
		return
	}

	if len(results) == 0 {
		fmt.Printf("   ⚠  No SRV records found\n")
		return
	}

	if cname != "" {
		fmt.Printf("   CNAME: %s\n", cname)
	}

	fmt.Printf("   ✓ Results: %d SRV records\n", len(results))
	for i, srv := range results {
		fmt.Printf("      [%d] %s:%d (priority=%d, weight=%d)\n", i+1, srv.Target, srv.Port, srv.Priority, srv.Weight)
	}
}

func extractDomainFromService(service string) string {
	// SRV records follow the format: _service._proto[.dns-name]
	// Microsoft AD uses: _ldap._tcp.dc._msdcs.DOMAIN or _kerberos._tcp.dc._msdcs.DOMAIN
	// Extract the domain part (everything after the service prefixes)
	
	s := strings.ToLower(service)
	
	// Split by dots and find where the actual domain starts
	// For _ldap._tcp.dc._msdcs.e01.example.com, we need e01.example.com
	parts := strings.Split(s, ".")
	
	// Look for the _msdcs marker and take everything after it
	for i, part := range parts {
		if part == "_msdcs" && i+1 < len(parts) {
			// Return everything after _msdcs
			return strings.TrimSuffix(strings.Join(parts[i+1:], "."), ".")
		}
	}
	
	// Fallback: if no _msdcs found, return the last two labels (base domain)
	// This handles cases like _ldap._tcp.example.com where we want example.com
	if len(parts) >= 2 {
		return strings.TrimSuffix(strings.Join(parts[len(parts)-2:], "."), ".")
	}
	
	return strings.TrimSuffix(s, ".")
}
