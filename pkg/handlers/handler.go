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
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

// Handler implements the RequestHandler interface and processes winbindd commands.
// It connects to Active Directory via LDAP to fulfill requests.
type Handler struct {
	adClient              *ldapclient.ADClient
	domain                string
	dnsDomain             string
	protocolVersion       int
	config                *config.Config
	netbiosNameCache      string                          // Cache for the netbios domain name from AD
	netbiosNameErr        error                           // Cache for any error when fetching netbios name
	netbiosNameFetched    bool                            // Flag to track if we've already tried to fetch
	domainSIDCache        string                          // Cache for the domain SID from AD
	domainSIDErr          error                           // Cache for any error when fetching domain SID
	domainSIDFetched      bool                            // Flag to track if we've already tried to fetch
	trustDomainCacheMu    sync.RWMutex                    // Protects trustDomainCache
	trustDomainCache      []ldapclient.TrustedDomainInfo // Cache of trust domains with online status
	trustDomainLastScan   time.Time                       // Time of last trust domain scan
	trustDomainStopChan   chan struct{}                   // Channel to signal background scanner to stop
	dcCacheMu             sync.RWMutex                    // Protects dcCache
	dcCache               map[string][]dcInfo             // Cached DCs keyed by DNS domain
	dcCacheLastScan       time.Time                       // Time of last DC cache refresh
	dcLookupStopChan      chan struct{}                   // Channel to signal DC lookup scanner to stop
}

type dcInfo struct {
	Name string
	IP   string
}

// NewHandler creates a new request handler with an Active Directory client.
// The domain and dnsDomain parameters specify the NetBIOS and DNS domain names.
// The protocolVersion specifies which winbind protocol version to use (32-33).
// The cfg parameter provides configuration including domain SID overrides.
func NewHandler(adClient *ldapclient.ADClient, domain, dnsDomain string, protocolVersion int, cfg *config.Config) *Handler {
	h := &Handler{
		adClient:            adClient,
		domain:              domain,
		dnsDomain:           dnsDomain,
		protocolVersion:     protocolVersion,
		config:              cfg,
		trustDomainCache:    make([]ldapclient.TrustedDomainInfo, 0),
		trustDomainStopChan: make(chan struct{}),
		dcCache:             make(map[string][]dcInfo),
		dcLookupStopChan:    make(chan struct{}),
	}

	// Start background trust domain scanner on startup
	go h.backgroundTrustDomainScanner()
	// Start background DC lookup scanner on startup
	go h.backgroundDCLookupScanner()

	return h
}

// HandleRequest processes a winbindd request and returns a response.
// It routes the request to the appropriate handler based on the command code.
func (h *Handler) HandleRequest(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	switch req.Cmd {
	case protocol.WINBINDD_NULL:
		return h.handlePing(req)

	case protocol.WINBINDD_INTERFACE_VERSION_OP:
		return h.handleInterfaceVersion(req)

	case protocol.WINBINDD_INTERFACE_VERSION_QUERY:
		return h.handleInterfaceVersion(req)

	case protocol.WINBINDD_PING:
		return h.handlePing(req)

	case protocol.WINBINDD_INFO:
		return h.handleInfo(req)

	case protocol.WINBINDD_DOMAIN_NAME:
		return h.handleDomainName(req)

	case protocol.WINBINDD_DOMAIN_INFO:
		return h.handleDomainInfo(req)

	case protocol.WINBINDD_GETDCNAME:
		return h.handleGetDCName(req)

	case protocol.WINBINDD_NETBIOS_NAME:
		return h.handleNetbiosName(req)

	case protocol.WINBINDD_GETPWNAM:
		return h.handleGetPwNam(req)

	case protocol.WINBINDD_GETPWUID:
		return h.handleGetPwUid(req)

	case protocol.WINBINDD_GETGRNAM:
		return h.handleGetGrNam(req)

	case protocol.WINBINDD_GETGRGID:
		return h.handleGetGrGid(req)

	case protocol.WINBINDD_PAM_AUTH:
		return h.handlePamAuth(req)

	case protocol.WINBINDD_LIST_USERS:
		return h.handleListUsers(req)

	case protocol.WINBINDD_LIST_GROUPS:
		return h.handleListGroups(req)

	case protocol.WINBINDD_GETGROUPS:
		return h.handleGetGroups(req)

	case protocol.WINBINDD_GETUSERSIDS:
		return h.handleGetUserSids(req)

	case protocol.WINBINDD_LOOKUPSID:
		return h.handleLookupSid(req)

	case protocol.WINBINDD_LOOKUPNAME:
		return h.handleLookupName(req)

	case protocol.WINBINDD_SID_TO_UID:
		return h.handleSidToUid(req)

	case protocol.WINBINDD_SID_TO_GID:
		return h.handleSidToGid(req)

	case protocol.WINBINDD_UID_TO_SID:
		return h.handleUidToSid(req)

	case protocol.WINBINDD_GID_TO_SID:
		return h.handleGidToSid(req)

	case protocol.WINBINDD_ALLOCATE_UID:
		return h.handleAllocateUid(req)

	case protocol.WINBINDD_CHECK_MACHACC:
		return h.handleCheckMachineAccount(req)

	case protocol.WINBINDD_GETGRENT:
		return h.handleGetGrEnt(req)

	case protocol.WINBINDD_GETPWENT:
		return h.handleGetPwEnt(req)

	case protocol.WINBINDD_LIST_TRUSTDOM:
		return h.handleListTrustDom(req)

	case protocol.WINBINDD_GETPWSID:
		return h.handleGetPwSid(req)

	default:
		log.Printf("Unhandled command: %d", req.Cmd)
		resp.Result = protocol.WINBINDD_ERROR
		return resp, fmt.Errorf("unhandled command: %d", req.Cmd)
	}
}

// handleInterfaceVersion returns the winbind interface version
func (h *Handler) handleInterfaceVersion(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	// Return interface version as a 32-bit integer in the data field.
	version := h.protocolVersion
	if version == 0 {
		version = int(protocol.DefaultProtocolVersion)
	}
	binary.LittleEndian.PutUint32(resp.Data[0:4], uint32(version))

	log.Printf("Interface version requested: %d", version)
	return resp, nil
}

// handlePing responds to ping requests
// For WINBINDD_NULL (cmd=0), the protocol version is returned in the first 4 bytes of Data
func (h *Handler) handlePing(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	version := h.protocolVersion
	if version == 0 {
		version = int(protocol.DefaultProtocolVersion)
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	// Protocol version goes in first 4 bytes of Data array
	binary.LittleEndian.PutUint32(resp.Data[0:4], uint32(version))

	return resp, nil
}

// handleInfo returns server information
func (h *Handler) handleInfo(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	// winbindd_info: separator byte + samba_version fstring (256 bytes).
	resp.Data[0] = byte('\\')
	// Match Samba winbindd version string for wire compatibility.
	protocol.SetString(resp.Data[1:1+protocol.FSTRING_LEN], "4.22.6-Debian-4.22.6+dfsg-0+deb13u1")

	return resp, nil
}

// handleDomainName returns the NetBIOS domain name fetched from AD
func (h *Handler) handleDomainName(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	// Try to get the netbios domain name from AD (with caching)
	var netbiosName string

	if !h.netbiosNameFetched && h.adClient != nil {
		// Fetch and cache the netbios name from AD
		name, err := h.adClient.GetNetbiosName()
		h.netbiosNameFetched = true
		if err != nil {
			h.netbiosNameErr = err
			log.Printf("Failed to fetch netbios domain name from AD: %v", err)
		} else {
			h.netbiosNameCache = name
		}
	}

	// Use cached netbios name if available, otherwise fall back to configured domain
	if h.netbiosNameCache != "" {
		netbiosName = h.netbiosNameCache
	} else if h.netbiosNameErr != nil {
		// If we had an error fetching, fall back to configured domain
		log.Printf("Using configured domain name due to AD fetch error: %v", h.netbiosNameErr)
		netbiosName = h.domain
	} else {
		// If no AD client or haven't tried yet, use configured domain
		netbiosName = h.domain
	}

	protocol.SetString(resp.Data[:], netbiosName)
	log.Printf("Domain name requested: %s", netbiosName)

	return resp, nil
}

// handleNetbiosName returns the NetBIOS name (machine/computer name)
func (h *Handler) handleNetbiosName(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	// Get the short hostname (without domain). os.Hostname() might return FQDN,
	// so extract just the machine name part (before the first dot).
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = h.domain
	} else if idx := strings.Index(hostname, "."); idx != -1 {
		// If hostname contains dots, extract just the machine name part
		hostname = hostname[:idx]
	}

	protocol.SetString(resp.Data[:], strings.ToUpper(hostname))

	return resp, nil
}

// handleDomainInfo returns comprehensive domain information
// This command returns domain metadata including NetBIOS name and DNS name
func (h *Handler) handleDomainInfo(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	// Try to get the netbios domain name from AD (with caching)
	var netbiosName string

	if !h.netbiosNameFetched && h.adClient != nil {
		// Fetch and cache the netbios name from AD
		name, err := h.adClient.GetNetbiosName()
		h.netbiosNameFetched = true
		if err != nil {
			h.netbiosNameErr = err
			log.Printf("Failed to fetch netbios domain name from AD: %v", err)
		} else {
			h.netbiosNameCache = name
		}
	}

	// Use cached netbios name if available, otherwise fall back to configured domain
	if h.netbiosNameCache != "" {
		netbiosName = h.netbiosNameCache
	} else if h.netbiosNameErr != nil {
		// If we had an error fetching, fall back to configured domain
		log.Printf("Using configured domain name due to AD fetch error: %v", h.netbiosNameErr)
		netbiosName = h.domain
	} else {
		// If no AD client or haven't tried yet, use configured domain
		netbiosName = h.domain
	}

	// Try to get domain SID from AD (with caching)
	var domainSID string
	if !h.domainSIDFetched && h.adClient != nil {
		sid, err := h.adClient.GetDomainSID()
		h.domainSIDFetched = true
		if err != nil {
			h.domainSIDErr = err
			log.Printf("Failed to fetch domain SID from AD: %v", err)
		} else {
			h.domainSIDCache = sid
		}
	}

	if h.domainSIDCache != "" {
		domainSID = h.domainSIDCache
	} else if h.domainSIDErr != nil {
		log.Printf("Using empty domain SID due to AD fetch error: %v", h.domainSIDErr)
		domainSID = ""
	}

	info := protocol.WinbinddDomainInfo{}
	protocol.SetString(info.Name[:], netbiosName)
	protocol.SetString(info.AltName[:], strings.ToUpper(h.dnsDomain))
	protocol.SetString(info.SID[:], domainSID)
	info.NativeMode = 1
	info.ActiveDirectory = 1
	info.Primary = 1

	buf := new(bytes.Buffer)
	if err := binary.Write(buf, binary.LittleEndian, info); err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, err
	}
	copy(resp.Data[:], buf.Bytes())
	log.Printf("Domain info requested: %s (%s)", netbiosName, h.dnsDomain)

	return resp, nil
}

// handleGetDCName returns all cached domain controllers for a domain
// This command returns the names and addresses of all accessible DCs for the given domain.
// Response format in ExtraData: For each DC: [uint32 NameLen][Name (null-terminated)][uint32 IPLen][IP (null-terminated)]
func (h *Handler) handleGetDCName(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	// Extract the domain name from the request and normalize for lookup
	domainRequested := protocol.ExtractString(req.Domain[:])
	lookupDomain := h.normalizeDomainForLookup(domainRequested)

	dcs := h.getDCsFromCache(lookupDomain)
	if len(dcs) == 0 {
		log.Printf("No cached DC information available for domain: %s (lookup=%s)", domainRequested, lookupDomain)
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, nil
	}

	// Build DC info structure with count of DCs
	dcInfo := protocol.WinbinddDCInfo{
		NumDCs: uint32(len(dcs)),
	}

	buf := new(bytes.Buffer)
	if err := binary.Write(buf, binary.LittleEndian, dcInfo); err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, err
	}
	copy(resp.Data[:], buf.Bytes())

	// Build extra data with all DCs
	// Format: For each DC: [uint32 NameLen][Name (null-terminated)][uint32 IPLen][IP (null-terminated)]
	extraBuf := new(bytes.Buffer)
	for _, dc := range dcs {
		// Write name length and name
		nameLen := uint32(len(dc.Name) + 1) // +1 for null terminator
		binary.Write(extraBuf, binary.LittleEndian, nameLen)
		extraBuf.WriteString(dc.Name)
		extraBuf.WriteByte(0) // Null terminator

		// Write IP length and IP
		ipLen := uint32(len(dc.IP) + 1) // +1 for null terminator
		binary.Write(extraBuf, binary.LittleEndian, ipLen)
		extraBuf.WriteString(dc.IP)
		extraBuf.WriteByte(0) // Null terminator
	}

	resp.ExtraData = extraBuf.Bytes()

	log.Printf("GetDCName requested for domain: %s, returning %d DCs", domainRequested, len(dcs))
	for i, dc := range dcs {
		log.Printf("  DC[%d]: %s (%s)", i, dc.Name, dc.IP)
	}

	return resp, nil
}

// backgroundDCLookupScanner runs periodically to refresh cached DC lists per domain
func (h *Handler) backgroundDCLookupScanner() {
	log.Printf("Starting background DC lookup scanner (rescan interval: %d minutes)", h.config.Domain.DCRescanMins)

	// Initial scan on startup
	if len(h.getTrustDomainsFromCache()) == 0 {
		h.scanTrustDomains()
	}
	h.scanDomainDCs()

	rescanMinutes := time.Duration(h.config.Domain.DCRescanMins)
	ticker := time.NewTicker(rescanMinutes * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			log.Printf("Refreshing DC cache (interval: %d minutes)", h.config.Domain.DCRescanMins)
			h.scanDomainDCs()
		case <-h.dcLookupStopChan:
			log.Printf("Stopping DC lookup scanner")
			return
		}
	}
}

func (h *Handler) scanDomainDCs() {
	domains := h.getDomainsForDCLookup()
	if len(domains) == 0 {
		log.Printf("No domains available for DC lookup")
		return
	}

	log.Printf("Refreshing DC cache for %d domains", len(domains))

	oldCache := h.copyDCCache()
	results := make(chan struct {
		domain string
		dcs    []dcInfo
	}, len(domains))

	var wg sync.WaitGroup
	for _, domain := range domains {
		wg.Add(1)
		go func(d string) {
			defer wg.Done()
			results <- struct {
				domain string
				dcs    []dcInfo
			}{domain: d, dcs: h.lookupDomainDCs(d)}
		}(domain)
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	newCache := make(map[string][]dcInfo, len(domains))
	for res := range results {
		if len(res.dcs) > 0 {
			newCache[res.domain] = res.dcs
			continue
		}
		if cached, ok := oldCache[res.domain]; ok {
			newCache[res.domain] = cached
		} else {
			newCache[res.domain] = nil
		}
	}

	h.dcCacheMu.Lock()
	h.dcCache = newCache
	h.dcCacheLastScan = time.Now()
	h.dcCacheMu.Unlock()
}

func (h *Handler) lookupDomainDCs(domain string) []dcInfo {
	if domain == "" {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	service := "_ldap._tcp.dc._msdcs." + domain
	resolver := &net.Resolver{}
	_, addrs, err := resolver.LookupSRV(ctx, "", "", service)
	if err != nil || len(addrs) == 0 {
		return nil
	}

	dcMap := make(map[string]dcInfo, len(addrs))
	for _, srv := range addrs {
		name := strings.TrimSuffix(srv.Target, ".")
		if name == "" {
			continue
		}

		ipAddrs, err := resolver.LookupIPAddr(ctx, name)
		if err != nil || len(ipAddrs) == 0 {
			continue
		}

		ip := ipAddrs[0].IP
		for _, addr := range ipAddrs {
			if addr.IP.To4() != nil {
				ip = addr.IP
				break
			}
		}

		key := strings.ToLower(name)
		dcMap[key] = dcInfo{Name: name, IP: ip.String()}
	}

	if len(dcMap) == 0 {
		return nil
	}

	result := make([]dcInfo, 0, len(dcMap))
	for _, dc := range dcMap {
		result = append(result, dc)
	}

	return result
}

func (h *Handler) getDomainsForDCLookup() []string {
	domainSet := make(map[string]struct{})

	if h.dnsDomain != "" {
		key := strings.ToLower(strings.TrimSuffix(h.dnsDomain, "."))
		domainSet[key] = struct{}{}
	}

	trusted := h.getTrustDomainsFromCache()
	for _, td := range trusted {
		if td.DNSDomain == "" {
			continue
		}
		key := strings.ToLower(strings.TrimSuffix(td.DNSDomain, "."))
		domainSet[key] = struct{}{}
	}

	result := make([]string, 0, len(domainSet))
	for domain := range domainSet {
		result = append(result, domain)
	}

	return result
}

func (h *Handler) normalizeDomainForLookup(domainRequested string) string {
	trimmed := strings.TrimSpace(domainRequested)
	if trimmed == "" {
		return strings.ToLower(strings.TrimSuffix(h.dnsDomain, "."))
	}

	if strings.Contains(trimmed, ".") {
		return strings.ToLower(strings.TrimSuffix(trimmed, "."))
	}

	if strings.EqualFold(trimmed, h.domain) {
		return strings.ToLower(strings.TrimSuffix(h.dnsDomain, "."))
	}
	if h.config.Domain.NetbiosName != "" && strings.EqualFold(trimmed, h.config.Domain.NetbiosName) {
		return strings.ToLower(strings.TrimSuffix(h.dnsDomain, "."))
	}

	trusted := h.getTrustDomainsFromCache()
	for _, td := range trusted {
		if strings.EqualFold(trimmed, td.Domain) && td.DNSDomain != "" {
			return strings.ToLower(strings.TrimSuffix(td.DNSDomain, "."))
		}
		if strings.EqualFold(trimmed, td.DNSDomain) {
			return strings.ToLower(strings.TrimSuffix(td.DNSDomain, "."))
		}
	}

	return strings.ToLower(strings.TrimSuffix(trimmed, "."))
}

func (h *Handler) getDCsFromCache(domain string) []dcInfo {
	if domain == "" {
		return nil
	}

	h.dcCacheMu.RLock()
	defer h.dcCacheMu.RUnlock()

	entries, ok := h.dcCache[domain]
	if !ok || len(entries) == 0 {
		return nil
	}

	result := make([]dcInfo, len(entries))
	copy(result, entries)
	return result
}

func (h *Handler) copyDCCache() map[string][]dcInfo {
	h.dcCacheMu.RLock()
	defer h.dcCacheMu.RUnlock()

	result := make(map[string][]dcInfo, len(h.dcCache))
	for domain, entries := range h.dcCache {
		if len(entries) == 0 {
			result[domain] = nil
			continue
		}
		copyEntries := make([]dcInfo, len(entries))
		copy(copyEntries, entries)
		result[domain] = copyEntries
	}

	return result
}

// handleGetPwNam looks up user by name
func (h *Handler) handleGetPwNam(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	// For GETPWNAM, username is stored at User[40:]
	// Position 0-33: calling process name ("wbinfo")
	// Position 34-39: 6 bytes padding
	// Position 40+: actual username to lookup ("user01")
	username := protocol.ExtractString(req.User[40:])

	// Fallback: try Data field if username is empty
	if username == "" {
		username = protocol.ExtractString(req.Data[:])
	}

	// Strip domain prefix if present (DOMAIN\user or user@domain)
	if idx := strings.Index(username, "\\"); idx != -1 {
		username = username[idx+1:]
	} else if idx := strings.Index(username, "@"); idx != -1 {
		username = username[:idx]
	}

	log.Printf("Looking up user: %s", username)

	userInfo, err := h.adClient.GetUserByName(username)
	if err != nil {
		log.Printf("User lookup failed for %s: %v", username, err)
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

	// Use binary.Write to properly serialize the Winpasswd struct
	buf := new(bytes.Buffer)
	if err := binary.Write(buf, binary.LittleEndian, passwd); err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, err
	}

	serialized := buf.Bytes()
	log.Printf("DEBUG: Serialized passwd is %d bytes", len(serialized))
	log.Printf("DEBUG: passwd.PWUID=%d at bytes 512-515: %v", passwd.PWUID, serialized[512:516])
	log.Printf("DEBUG: passwd.PWGID=%d at bytes 516-519: %v", passwd.PWGID, serialized[516:520])

	// Copy serialized data to response
	copy(resp.Data[:], serialized)

	log.Printf("User found: %s (UID: %d, GID: %d)", userInfo.Username, userInfo.UID, userInfo.GID)

	return resp, nil
}

// handleGetPwUid looks up user information by POSIX UID.
// It queries Active Directory and returns passwd structure data.
func (h *Handler) handleGetPwUid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	uid := binary.LittleEndian.Uint32(req.User[40:44])
	if uid == 0 {
		uid = req.UID
	}

	log.Printf("Looking up user by UID: %d", uid)

	userInfo, err := h.adClient.GetUserByUID(uid)
	if err != nil {
		log.Printf("User lookup by UID failed for %d: %v", uid, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, err
	}

	passwd := protocol.Winpasswd{
		PWUID: userInfo.UID,
		PWGID: userInfo.GID,
	}

	protocol.SetString(passwd.PWName[:], userInfo.Username)
	protocol.SetString(passwd.PWPasswd[:], "x")
	protocol.SetString(passwd.PWGecos[:], userInfo.Gecos)
	protocol.SetString(passwd.PWDir[:], userInfo.HomeDirectory)
	protocol.SetString(passwd.PWShell[:], userInfo.Shell)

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

	log.Printf("User found by UID: %s (UID: %d)", userInfo.Username, uid)

	return resp, nil
}

// handleGetGrNam looks up group information by group name.
// It queries Active Directory and returns group structure data.
func (h *Handler) handleGetGrNam(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	// For GETGRNAM, group name is stored at User[40:]
	// (same structure as GETPWNAM - calling process at 0-33, padding 34-39, target at 40+)
	groupname := protocol.ExtractString(req.User[40:])

	// Fallback: try Data field if groupname is empty
	if groupname == "" {
		groupname = protocol.ExtractString(req.Data[:])
	}

	// Strip domain prefix if present
	if idx := strings.Index(groupname, "\\"); idx != -1 {
		groupname = groupname[idx+1:]
	}

	log.Printf("Looking up group: %s", groupname)

	groupInfo, err := h.adClient.GetGroupByName(groupname)
	if err != nil {
		log.Printf("Group lookup failed for %s: %v", groupname, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, err
	}

	group := protocol.Wingroup{
		GRGID:    groupInfo.GID,
		NumGrMem: uint32(len(groupInfo.Members)),
	}

	protocol.SetString(group.GRName[:], groupInfo.Name)
	protocol.SetString(group.GRPasswd[:], "x")

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	copy(resp.Data[:], group.GRName[:])
	copy(resp.Data[256:], group.GRPasswd[:])
	resp.Data[512] = byte(group.GRGID)
	resp.Data[513] = byte(group.GRGID >> 8)
	resp.Data[514] = byte(group.GRGID >> 16)
	resp.Data[515] = byte(group.GRGID >> 24)
	resp.Data[516] = byte(group.NumGrMem)
	resp.Data[517] = byte(group.NumGrMem >> 8)
	resp.Data[518] = byte(group.NumGrMem >> 16)
	resp.Data[519] = byte(group.NumGrMem >> 24)

	log.Printf("Group found: %s (GID: %d, members: %d)", groupInfo.Name, groupInfo.GID, len(groupInfo.Members))

	return resp, nil
}

// handleGetGrGid looks up group information by POSIX GID.
// It queries Active Directory and returns group structure data.
func (h *Handler) handleGetGrGid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	// GETGRGID requests store the binary GID at User[40:44].
	gid := binary.LittleEndian.Uint32(req.User[40:44])
	if gid == 0 {
		gidStr := protocol.ExtractString(req.Group[40:])
		if gidStr != "" {
			fmt.Sscanf(gidStr, "%d", &gid)
		} else {
			gid = req.GID
		}
	}

	if gid == 0 {
		log.Printf("Invalid GID in request")
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, fmt.Errorf("invalid GID")
	}

	log.Printf("Looking up group by GID: %d", gid)

	groupInfo, err := h.adClient.GetGroupByGID(gid)
	if err != nil {
		log.Printf("Group lookup by GID failed for %d: %v", gid, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, err
	}

	group := protocol.Wingroup{
		GRGID:    groupInfo.GID,
		NumGrMem: uint32(len(groupInfo.Members)),
	}

	protocol.SetString(group.GRName[:], groupInfo.Name)
	protocol.SetString(group.GRPasswd[:], "x")

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	// Serialize Wingroup struct using binary.Write() like GETPWNAM
	buf := new(bytes.Buffer)
	if err := binary.Write(buf, binary.LittleEndian, group); err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, err
	}

	serialized := buf.Bytes()
	copy(resp.Data[:], serialized)

	log.Printf("Group found: %s (GID: %d, members: %d)", groupInfo.Name, groupInfo.GID, len(groupInfo.Members))

	return resp, nil
}

// handlePamAuth performs PAM-style authentication for a user.
// It validates credentials against Active Directory via LDAP bind.
func (h *Handler) handlePamAuth(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	username := protocol.ExtractString(req.User[:])
	password := protocol.ExtractString(req.Data[:])

	// Strip domain prefix
	if idx := strings.Index(username, "\\"); idx != -1 {
		username = username[idx+1:]
	} else if idx := strings.Index(username, "@"); idx != -1 {
		username = username[:idx]
	}

	log.Printf("PAM authentication request for user: %s", username)

	err := h.adClient.AuthenticateUser(username, password)
	if err != nil {
		log.Printf("Authentication failed for %s: %v", username, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, err
	}

	log.Printf("Authentication successful for user: %s", username)

	return &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}, nil
}

// handleListUsers returns a comma-separated list of all Active Directory users.
// The list is returned in the ExtraData field of the response.
func (h *Handler) handleListUsers(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	log.Printf("Listing all users")

	users, err := h.adClient.ListUsers()
	if err != nil {
		log.Printf("Failed to list users: %v", err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, err
	}

	// Build comma-separated list of usernames
	var userList strings.Builder
	for i, user := range users {
		if i > 0 {
			userList.WriteString(",")
		}
		userList.WriteString(user.Username)
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
		ExtraData:     []byte(userList.String()),
	}

	binary.LittleEndian.PutUint32(resp.Data[0:4], uint32(len(users)))

	log.Printf("Listed %d users", len(users))

	return resp, nil
}

// handleListGroups returns a comma-separated list of all Active Directory groups.
// The list is returned in the ExtraData field of the response.
func (h *Handler) handleListGroups(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	log.Printf("Listing all groups")

	groups, err := h.adClient.ListGroups()
	if err != nil {
		log.Printf("Failed to list groups: %v", err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, err
	}

	// Build comma-separated list of group names
	var groupList strings.Builder
	for i, group := range groups {
		if i > 0 {
			groupList.WriteString(",")
		}
		groupList.WriteString(group.Name)
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
		ExtraData:     []byte(groupList.String()),
	}

	binary.LittleEndian.PutUint32(resp.Data[0:4], uint32(len(groups)))

	log.Printf("Listed %d groups", len(groups))

	return resp, nil
}

// handleGetGroups returns the list of groups a user belongs to.
// Returns the groups as an array of GIDs in the extra data.
func (h *Handler) handleGetGroups(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	// For GETGROUPS, username is stored at User[40:] (like GETPWNAM)
	// Position 0-33: calling process name ("wbinfo")
	// Position 34-39: 6 bytes padding
	// Position 40+: actual username to lookup
	username := protocol.ExtractString(req.User[40:])

	// Fallback: try full User field if username is empty
	if username == "" {
		username = protocol.ExtractString(req.User[:])
	}

	// Strip domain prefix if present
	if idx := strings.Index(username, "\\"); idx != -1 {
		username = username[idx+1:]
	} else if idx := strings.Index(username, "@"); idx != -1 {
		username = username[:idx]
	}

	log.Printf("Getting groups for user: %s", username)

	gids, err := h.adClient.GetUserGroups(username)
	if err != nil {
		log.Printf("Failed to get groups for %s: %v", username, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, err
	}

	// Pack GIDs into extra data as uint32 array (little-endian)
	extraData := make([]byte, len(gids)*4)
	for i, gid := range gids {
		offset := i * 4
		extraData[offset] = byte(gid)
		extraData[offset+1] = byte(gid >> 8)
		extraData[offset+2] = byte(gid >> 16)
		extraData[offset+3] = byte(gid >> 24)
	}

	resp := &protocol.WinbinddResponse{
		Result:    protocol.WINBINDD_OK,
		ExtraData: extraData,
		ExtraLen:  uint32(len(extraData)),
	}

	// Store count in first 4 bytes of Data as uint32 (little-endian)
	binary.LittleEndian.PutUint32(resp.Data[0:4], uint32(len(gids)))

	log.Printf("Found %d groups for user %s: %v", len(gids), username, gids)

	return resp, nil
}

// handleGetUserSids returns the SIDs for a user (user SID + group SIDs).
// This is similar to handleGetGroups but returns SIDs instead of GIDs.
func (h *Handler) handleGetUserSids(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	username := protocol.ExtractString(req.User[:])

	// Strip domain prefix if present
	if idx := strings.Index(username, "\\"); idx != -1 {
		username = username[idx+1:]
	} else if idx := strings.Index(username, "@"); idx != -1 {
		username = username[:idx]
	}

	log.Printf("Getting SIDs for user: %s", username)

	// Get user info to get user SID
	userInfo, err := h.adClient.GetUserByName(username)
	if err != nil {
		log.Printf("Failed to get user info for %s: %v", username, err)
		return &protocol.WinbinddResponse{
			Result: protocol.WINBINDD_ERROR,
		}, err
	}

	// Get user's groups
	gids, err := h.adClient.GetUserGroups(username)
	if err != nil {
		log.Printf("Failed to get groups for %s: %v", username, err)
		return &protocol.WinbinddResponse{
			Result: protocol.WINBINDD_ERROR,
		}, err
	}

	// Build SID list: user SID + group SIDs
	var sidList strings.Builder
	sidList.WriteString(userInfo.SID)

	for _, gid := range gids {
		groupSid, err := h.adClient.GIDToSID(gid)
		if err == nil {
			sidList.WriteString("\n")
			sidList.WriteString(groupSid)
		}
	}

	resp := &protocol.WinbinddResponse{
		Result:    protocol.WINBINDD_OK,
		ExtraData: []byte(sidList.String()),
	}

	log.Printf("Found %d SIDs for user %s", 1+len(gids), username)

	return resp, nil
}

// handleLookupSid converts a Windows SID to an account name.
func (h *Handler) handleLookupSid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	sid := protocol.ExtractString(req.Data[:])

	log.Printf("Looking up SID: %s", sid)

	name, accountType, err := h.adClient.LookupSID(sid)
	if err != nil {
		log.Printf("SID lookup failed for %s: %v", sid, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, err
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	// Format: DOMAIN\name
	fullName := fmt.Sprintf("%s\\%s", h.domain, name)
	protocol.SetString(resp.Data[:], fullName)

	// Store account type in extra field (1=user, 2=group)
	resp.Data[256] = byte(accountType)

	log.Printf("SID %s resolved to %s (type %d)", sid, fullName, accountType)

	return resp, nil
}

// handleLookupName converts an account name to a Windows SID.
func (h *Handler) handleLookupName(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	// Name can be in Domain or User field depending on request type
	name := protocol.ExtractString(req.User[:])
	if name == "" {
		name = protocol.ExtractString(req.Data[:])
	}

	// Strip domain prefix if present
	if idx := strings.Index(name, "\\"); idx != -1 {
		name = name[idx+1:]
	} else if idx := strings.Index(name, "@"); idx != -1 {
		name = name[:idx]
	}

	log.Printf("Looking up name: %s", name)

	sid, accountType, err := h.adClient.LookupName(name)
	if err != nil {
		log.Printf("Name lookup failed for %s: %v", name, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, err
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	protocol.SetString(resp.Data[:], sid)
	resp.Data[256] = byte(accountType)

	log.Printf("Name %s resolved to SID %s (type %d)", name, sid, accountType)

	return resp, nil
}

// handleSidToUid converts a Windows SID to a Unix UID.
func (h *Handler) handleSidToUid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	sid := protocol.ExtractString(req.Data[:])

	log.Printf("Converting SID to UID: %s", sid)

	uid, err := h.adClient.SIDToUID(sid)
	if err != nil {
		log.Printf("SID to UID conversion failed for %s: %v", sid, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, err
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	// Store UID in data field as uint32
	resp.Data[0] = byte(uid)
	resp.Data[1] = byte(uid >> 8)
	resp.Data[2] = byte(uid >> 16)
	resp.Data[3] = byte(uid >> 24)

	log.Printf("SID %s converted to UID %d", sid, uid)

	return resp, nil
}

// handleSidToGid converts a Windows SID to a Unix GID.
func (h *Handler) handleSidToGid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	sid := protocol.ExtractString(req.Data[:])

	log.Printf("Converting SID to GID: %s", sid)

	gid, err := h.adClient.SIDToGID(sid)
	if err != nil {
		log.Printf("SID to GID conversion failed for %s: %v", sid, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, err
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	// Store GID in data field as uint32
	resp.Data[0] = byte(gid)
	resp.Data[1] = byte(gid >> 8)
	resp.Data[2] = byte(gid >> 16)
	resp.Data[3] = byte(gid >> 24)

	log.Printf("SID %s converted to GID %d", sid, gid)

	return resp, nil
}

// handleUidToSid converts a Unix UID to a Windows SID.
func (h *Handler) handleUidToSid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	uid := req.UID

	log.Printf("Converting UID to SID: %d", uid)

	sid, err := h.adClient.UIDToSID(uid)
	if err != nil {
		log.Printf("UID to SID conversion failed for %d: %v", uid, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, err
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	protocol.SetString(resp.Data[:], sid)

	log.Printf("UID %d converted to SID %s", uid, sid)

	return resp, nil
}

// handleGidToSid converts a Unix GID to a Windows SID.
func (h *Handler) handleGidToSid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	gid := req.GID

	log.Printf("Converting GID to SID: %d", gid)

	sid, err := h.adClient.GIDToSID(gid)
	if err != nil {
		log.Printf("GID to SID conversion failed for %d: %v", gid, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, err
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	protocol.SetString(resp.Data[:], sid)

	log.Printf("GID %d converted to SID %s", gid, sid)

	return resp, nil
}

// handleAllocateUid allocates a new UID from the ID pool.
// This is typically used when creating new users dynamically.
// For now, we return an error as dynamic UID allocation is not supported.
func (h *Handler) handleAllocateUid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	log.Printf("UID allocation requested (not supported)")

	return &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_ERROR,
		StructVersion: 2,
	}, fmt.Errorf("dynamic UID allocation not supported")
}

// handleAllocateGid allocates a new GID from the ID pool.
// This is typically used when creating new groups dynamically.
// For now, we return an error as dynamic GID allocation is not supported.
func (h *Handler) handleAllocateGid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	log.Printf("GID allocation requested (not supported)")

	return &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_ERROR,
		StructVersion: 2,
	}, fmt.Errorf("dynamic GID allocation not supported")
}

// handleCheckMachineAccount verifies if the machine account is valid.
// This is used to check domain membership and trust relationships.
// For now, we always return success as this is typically a domain controller check.
func (h *Handler) handleCheckMachineAccount(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	log.Printf("Machine account check requested")

	// In a full implementation, this would verify the machine account credentials
	// For now, return success
	return &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}, nil
}

// handleNoop returns success for commands that expect an empty response.
func (h *Handler) handleNoop(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	return &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}, nil
}

// handleGetGrEnt returns the next group entry for enumeration.
// This is used by getgrent() to iterate through all groups.
// For simplicity, we return an error to indicate enumeration is not supported via this method.
func (h *Handler) handleGetGrEnt(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	log.Printf("Group enumeration requested (use LIST_GROUPS instead)")

	// Enumeration via GETGRENT is complex (requires maintaining state)
	// Clients should use LIST_GROUPS for getting all groups
	return &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_ERROR,
		StructVersion: 2,
	}, fmt.Errorf("group enumeration not supported, use LIST_GROUPS")
}

// handleGetPwEnt returns the next passwd entry for enumeration.
// This is used by getpwent() to iterate through all users.
// For simplicity, we return an error to indicate enumeration is not supported via this method.
func (h *Handler) handleGetPwEnt(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	log.Printf("User enumeration requested (use LIST_USERS instead)")

	// Enumeration via GETPWENT is complex (requires maintaining state)
	// Clients should use LIST_USERS for getting all users
	return &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_ERROR,
		StructVersion: 2,
	}, fmt.Errorf("user enumeration not supported, use LIST_USERS")
}

// handleListTrustDom returns a list of trusted domains in the proper order:
// 1. BUILTIN
// 2. Local machine NetBIOS domain
// 3. Domain we're joined to (configured domain)
// 4. Online trusted/routed domains
// 5. Offline trusted/routed domains
func (h *Handler) handleListTrustDom(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	log.Printf("Listing trusted domains")

	// Try to get the netbios domain name from AD (with caching)
	var netbiosName string
	if !h.netbiosNameFetched && h.adClient != nil {
		name, err := h.adClient.GetNetbiosName()
		h.netbiosNameFetched = true
		if err != nil {
			h.netbiosNameErr = err
			log.Printf("Failed to fetch netbios domain name from AD: %v", err)
		} else {
			h.netbiosNameCache = name
		}
	}

	if h.netbiosNameCache != "" {
		netbiosName = h.netbiosNameCache
	} else if h.netbiosNameErr != nil {
		log.Printf("Using configured domain name due to AD fetch error: %v", h.netbiosNameErr)
		netbiosName = h.domain
	} else {
		netbiosName = h.domain
	}

	// Override with config netbios_name if specified
	if h.config.Domain.NetbiosName != "" {
		netbiosName = h.config.Domain.NetbiosName
	}

	// Try to get domain SID from AD (with caching)
	var domainSID string
	if !h.domainSIDFetched && h.adClient != nil {
		sid, err := h.adClient.GetDomainSID()
		h.domainSIDFetched = true
		if err != nil {
			h.domainSIDErr = err
			log.Printf("Failed to fetch domain SID from AD: %v", err)
		} else {
			h.domainSIDCache = sid
		}
	}

	if h.domainSIDCache != "" {
		domainSID = h.domainSIDCache
	} else if h.domainSIDErr != nil {
		log.Printf("Using empty domain SID due to AD fetch error: %v", h.domainSIDErr)
		domainSID = ""
	}

	entries := make([]ldapclient.TrustedDomainInfo, 0, 8)

	// 1. Add BUILTIN entry
	entries = append(entries, ldapclient.TrustedDomainInfo{
		Domain:    "BUILTIN",
		DNSDomain: "",
		SID:       "S-1-5-32",
		TrustType: "Local",
		Inbound:   false,
		Outbound:  false,
		Forest:    false,
		Online:    true,
	})

	// 2. Add local machine NetBIOS domain entry
	if hostname, err := os.Hostname(); err == nil && hostname != "" {
		if idx := strings.Index(hostname, "."); idx != -1 {
			hostname = hostname[:idx]
		}
		hostname = strings.ToUpper(hostname)
		
		machineSID := h.config.Domain.LocalSID // Use configured SID if available
		if machineSID == "" {
			if sid, err := getLocalMachineSID(); err == nil {
				machineSID = sid
			} else if h.adClient != nil {
				if sid, err := h.adClient.GetComputerSID(hostname); err == nil {
					machineSID = sid
				}
			}
		}
		
		entries = append(entries, ldapclient.TrustedDomainInfo{
			Domain:    hostname,
			DNSDomain: "",
			SID:       machineSID,
			TrustType: "Local",
			Inbound:   false,
			Outbound:  false,
			Forest:    true,
			Online:    true,
		})
	}

	// 3. Add configured domain (we're joined to)
	entries = append(entries, ldapclient.TrustedDomainInfo{
		Domain:    netbiosName,
		DNSDomain: h.dnsDomain,
		SID:       domainSID,
		TrustType: "Workstation",
		Inbound:   true,
		Outbound:  false,
		Forest:    false,
		Online:    true,
	})

	// 4 & 5. Add trusted/routed domains (from cache, no live discovery)
	// The background scanner updates the cache periodically with online status
	var onlineTrusted, offlineTrusted []ldapclient.TrustedDomainInfo
	cached := h.getTrustDomainsFromCache()
	for _, domain := range cached {
		// Normalize trust types for routed domains
		if netbiosName != "" {
			domain.TrustType = normalizeRoutedTrustType(domain.TrustType, netbiosName)
		}
		
		if domain.Online {
			onlineTrusted = append(onlineTrusted, domain)
		} else {
			offlineTrusted = append(offlineTrusted, domain)
		}
	}

	// Add online trusted domains
	entries = append(entries, onlineTrusted...)
	// Add offline trusted domains
	entries = append(entries, offlineTrusted...)

	var domainList strings.Builder
	for i, entry := range entries {
		if i > 0 {
			domainList.WriteString("\n")
		}
		domainList.WriteString(formatTrustDomainEntry(entry))
	}
	if domainList.Len() > 0 {
		domainList.WriteByte(0)
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
		ExtraData:     []byte(domainList.String()),
	}

	// Encode TrustdomCnt as first 4 bytes of Data (little-endian uint32)
	// This matches the protocol: Data[0:4] contains count, remaining Data is padding
	// The trust domain entries are encoded in ExtraData as newline-separated, backslash-delimited strings
	binary.LittleEndian.PutUint32(resp.Data[0:4], uint32(len(entries)))


	log.Printf("Listed %d trusted domains", len(entries))

	return resp, nil
}

func formatTrustDomainEntry(entry ldapclient.TrustedDomainInfo) string {
	inbound := formatYesNo(entry.Inbound)
	outbound := formatYesNo(entry.Outbound)
	forest := formatYesNo(entry.Forest)
	status := "Offline"
	if entry.Online {
		status = "Online"
	}
	return strings.Join([]string{
		entry.Domain,
		entry.DNSDomain,
		entry.SID,
		entry.TrustType,
		inbound,
		outbound,
		forest,
		status,
	}, "\\")
}

func formatYesNo(value bool) string {
	if value {
		return "Yes"
	}
	return "No"
}

func getLocalMachineSID() (string, error) {
	output, err := exec.Command("net", "getlocalsid").Output()
	if err != nil {
		return "", err
	}
	for _, field := range strings.Fields(string(output)) {
		if strings.HasPrefix(field, "S-1-5-") {
			return strings.TrimSpace(field), nil
		}
	}
	return "", fmt.Errorf("local SID not found in net getlocalsid output")
}

func normalizeRoutedTrustType(trustType string, netbiosName string) string {
	const prefix = "Routed (via "
	if netbiosName == "" {
		return trustType
	}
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

	log.Printf("Found %d trust domains, checking online status...", len(trusted))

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
}