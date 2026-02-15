// Package handlers implements request handling for winbindd protocol commands.
// It translates winbindd requests into LDAP queries and formats responses.
package handlers

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/ldap"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

// Handler implements the RequestHandler interface and processes winbindd commands.
// It connects to Active Directory via LDAP to fulfill requests.
type Handler struct {
	adClient            *ldapclient.ADClient
	ldapClient          ldap.Client // Injected LDAP client (can be nil for backward compatibility)
	domain              string
	dnsDomain           string
	protocolVersion     int
	config              *config.Config
	netbiosNameCache    string                         // Cache for the netbios domain name from AD
	netbiosNameErr      error                          // Cache for any error when fetching netbios name
	netbiosNameFetched  bool                           // Flag to track if we've already tried to fetch
	domainSIDCache      string                         // Cache for the domain SID from AD
	domainSIDErr        error                          // Cache for any error when fetching domain SID
	domainSIDFetched    bool                           // Flag to track if we've already tried to fetch
	trustDomainCacheMu  sync.RWMutex                   // Protects trustDomainCache
	trustDomainCache    []ldapclient.TrustedDomainInfo // Cache of trust domains with online status
	trustDomainLastScan time.Time                      // Time of last trust domain scan
	trustDomainStopChan chan struct{}                  // Channel to signal background scanner to stop
	trustDomainScanMu   sync.Mutex                     // Serializes trust domain scans
	trustDomainScanCond *sync.Cond                     // Coordinates concurrent trust domain scans
	trustDomainScanning bool                           // Indicates a scan is in progress
	dcCacheMu           sync.RWMutex                   // Protects dcCache
	dcCache             map[string][]dcInfo            // Cached DCs keyed by DNS domain
	dcCacheLastScan     time.Time                      // Time of last DC cache refresh
	dcLookupStopChan    chan struct{}                  // Channel to signal DC lookup scanner to stop
	domainInfoCacheMu   sync.RWMutex                   // Protects domainInfoCache
	domainInfoCache     map[string]*domainInfo         // Cached domain metadata keyed by DNS domain
	domainInfoStopChan  chan struct{}                  // Channel to signal domain info scanner to stop
}

type dcInfo struct {
	if strings.HasPrefix(trustType, prefix) && strings.HasSuffix(trustType, ")") {
		return fmt.Sprintf("Routed (via %s)", netbiosName)
	}
	return trustType
}

// handleGetPwSid looks up user information by Windows SID.
// This is similar to handleGetPwNam but uses SID instead of name.
func (h *Handler) handleGetPwSid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	sid := protocol.ExtractString(req.Data[:])

	log.Printf("Looking up user by SID: %s", sid)

	userInfo, err := h.adClient.GetUserBySID(sid)
	if err != nil {
		log.Printf("User lookup by SID failed for %s: %v", sid, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, err
	}

	// Build passwd structure
	passwd := protocol.Winpasswd{
		PWUID: userInfo.UID,
		PWGID: userInfo.GID,
	}

	protocol.SetString(passwd.PWName[:], userInfo.Username)
	protocol.SetString(passwd.PWPasswd[:], "x")
	protocol.SetString(passwd.PWGecos[:], userInfo.Gecos)
	protocol.SetString(passwd.PWDir[:], userInfo.HomeDirectory)
	protocol.SetString(passwd.PWShell[:], userInfo.Shell)

	// Serialize passwd to response data
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	// Layout: name(0-255), uid(256-259), gid(260-263), passwd(264-519), gecos(520-775), dir(776-1031), shell(1032-1287)
	copy(resp.Data[:256], passwd.PWName[:])

	// UID and GID come right after the name
	resp.Data[256] = byte(passwd.PWUID)
	resp.Data[257] = byte(passwd.PWUID >> 8)
	resp.Data[258] = byte(passwd.PWUID >> 16)
	resp.Data[259] = byte(passwd.PWUID >> 24)

	resp.Data[260] = byte(passwd.PWGID)
	resp.Data[261] = byte(passwd.PWGID >> 8)
	resp.Data[262] = byte(passwd.PWGID >> 16)
	resp.Data[263] = byte(passwd.PWGID >> 24)

	// Then passwd and remaining fields
	copy(resp.Data[264:520], passwd.PWPasswd[:])
	copy(resp.Data[520:776], passwd.PWGecos[:])
	copy(resp.Data[776:1032], passwd.PWDir[:])
	copy(resp.Data[1032:1288], passwd.PWShell[:])

	log.Printf("User found by SID: %s (UID: %d, GID: %d)", userInfo.Username, userInfo.UID, userInfo.GID)

	return resp, nil
}

// backgroundTrustDomainScanner runs periodically to scan trust domain online status
func (h *Handler) backgroundTrustDomainScanner() {
	log.Printf("Starting background trust domain scanner (rescan interval: %d minutes)", h.config.Domain.TrustDomainRescanMins)

	// Initial scan on startup
	h.scanTrustDomains()

	// Rescan on interval
	rescanMinutes := time.Duration(h.config.Domain.TrustDomainRescanMins)
	ticker := time.NewTicker(rescanMinutes * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			log.Printf("Rescanning trust domain status (interval: %d minutes)", h.config.Domain.TrustDomainRescanMins)
			h.scanTrustDomains()
		case <-h.trustDomainStopChan:
			log.Printf("Stopping trust domain scanner")
			return
		}
	}
}

// scanTrustDomains queries AD for trust domains and checks their online status in parallel
func (h *Handler) scanTrustDomains() {
	h.trustDomainScanMu.Lock()
	if h.trustDomainScanning {
		for h.trustDomainScanning {
			h.trustDomainScanCond.Wait()
		}
		h.trustDomainScanMu.Unlock()
		return
	}
	h.trustDomainScanning = true
	h.trustDomainScanMu.Unlock()
	defer func() {
		h.trustDomainScanMu.Lock()
		h.trustDomainScanning = false
		h.trustDomainScanMu.Unlock()
		h.trustDomainScanCond.Broadcast()
	}()

	if h.adClient == nil {
		log.Printf("Cannot scan trust domains: AD client is nil")
		return
	}

	log.Printf("Scanning trust domains from AD...")
	trusted, err := h.adClient.ListTrustedDomains()
	if err != nil {
		log.Printf("Failed to list trusted domains during background scan: %v", err)
		return
	}

	log.Printf("Found %d trust domains (%s), checking online status...", len(trusted), formatTrustDomains(trusted))

	// Check online status for each domain in parallel using goroutines
	// This ensures one stalling domain doesn't block others
	var wg sync.WaitGroup
	for i := range trusted {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			trusted[idx].Online = h.checkDomainOnline(trusted[idx].DNSDomain)
		}(i)
	}
	wg.Wait()

	// Update the cache
	h.trustDomainCacheMu.Lock()
	h.trustDomainCache = trusted
	h.trustDomainLastScan = time.Now()
	h.trustDomainCacheMu.Unlock()

	log.Printf("Updated trust domain cache: %d domains, scanned at %s", len(trusted), h.trustDomainLastScan.Format(time.RFC3339))
}

func formatTrustDomains(trusted []ldapclient.TrustedDomainInfo) string {
	if len(trusted) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(trusted))
	for _, td := range trusted {
		name := td.DNSDomain
		if name == "" {
			name = td.Domain
		}
		if name == "" {
			name = "unknown"
		}
		parts = append(parts, name)
	}
	return strings.Join(parts, ", ")
}

// checkDomainOnline attempts to verify if a domain is online using DNS lookup with timeout
func (h *Handler) checkDomainOnline(dnsDomain string) bool {
	if dnsDomain == "" {
		return true // Local domain, assume online
	}

	// Try DNS SRV lookup with 5 second timeout
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	service := "_ldap._tcp.dc._msdcs." + dnsDomain

	// We need to use a resolver with context support
	resolver := &net.Resolver{}
	_, addrs, err := resolver.LookupSRV(ctx, "", "", service)
	return err == nil && len(addrs) > 0
}

// getTrustDomainsFromCache returns the cached trust domains
func (h *Handler) getTrustDomainsFromCache() []ldapclient.TrustedDomainInfo {
	h.trustDomainCacheMu.RLock()
	defer h.trustDomainCacheMu.RUnlock()

	// Return a copy of the cache
	result := make([]ldapclient.TrustedDomainInfo, len(h.trustDomainCache))
	copy(result, h.trustDomainCache)
	return result
}

// Stop signals the background scanner to stop
func (h *Handler) Stop() {
	select {
	case h.trustDomainStopChan <- struct{}{}:
	default:
	}
	select {
	case h.dcLookupStopChan <- struct{}{}:
	default:
	}
	select {
	case h.domainInfoStopChan <- struct{}{}:
	default:
	}
}
