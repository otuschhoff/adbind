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
	ldapClient          ldap.Client                    // Injected LDAP client (can be nil for backward compatibility)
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
	Name string
	IP   string
}

type domainInfo struct {
	GUID          string
	Forest        string
	Sites         []string
	ClientSite    string
	SitesLastScan time.Time
	GUIDFetched   bool
	ForestFetched bool
}

// NewHandler creates a new request handler with an Active Directory client.
// The domain and dnsDomain parameters specify the NetBIOS and DNS domain names.
// The protocolVersion specifies which winbind protocol version to use (32-33).
// The cfg parameter provides configuration including domain SID overrides.
func NewHandler(adClient *ldapclient.ADClient, domain, dnsDomain string, protocolVersion int, cfg *config.Config) *Handler {
	h := &Handler{
		adClient:            adClient,
		ldapClient:          nil, // Will be injected if available
		domain:              domain,
		dnsDomain:           dnsDomain,
		protocolVersion:     protocolVersion,
		config:              cfg,
		trustDomainCache:    make([]ldapclient.TrustedDomainInfo, 0),
		trustDomainStopChan: make(chan struct{}),
		dcCache:             make(map[string][]dcInfo),
		dcLookupStopChan:    make(chan struct{}),
		domainInfoCache:     make(map[string]*domainInfo),
		domainInfoStopChan:  make(chan struct{}),
	}
	h.trustDomainScanCond = sync.NewCond(&h.trustDomainScanMu)

	// Start background trust domain scanner on startup
	go h.backgroundTrustDomainScanner()
	// Start background DC lookup scanner on startup
	go h.backgroundDCLookupScanner()
	// Start background domain info scanner on startup
	go h.backgroundDomainInfoScanner()

	return h
}

// NewHandlerWithLDAP creates a new request handler with an Active Directory client and LDAP subsystem injection.
// This is the enhanced constructor that uses the extracted LDAP package for queries.
// The ldapClient can be nil for backward compatibility with the legacy ADClient methods.
func NewHandlerWithLDAP(adClient *ldapclient.ADClient, ldapClient ldap.Client, domain, dnsDomain string, protocolVersion int, cfg *config.Config) *Handler {
	h := NewHandler(adClient, domain, dnsDomain, protocolVersion, cfg)
	h.ldapClient = ldapClient
	return h
}

// Helper methods for unified LDAP/ADClient access

// convertLDAPUserInfo converts ldap.UserInfo to ldapclient.UserInfo
func convertLDAPUserInfo(info *ldap.UserInfo) *ldapclient.UserInfo {
	if info == nil {
		return nil
	}
	return &ldapclient.UserInfo{
		Username:      info.Username,
		UID:           info.UID,
		GID:           info.GID,
		Gecos:         info.Gecos,
		HomeDirectory: info.HomeDirectory,
		Shell:         info.Shell,
		SID:           info.SID,
		DN:            info.DN,
	}
}

// convertLDAPGroupInfo converts ldap.GroupInfo to ldapclient.GroupInfo
func convertLDAPGroupInfo(info *ldap.GroupInfo) *ldapclient.GroupInfo {
	if info == nil {
		return nil
	}
	members := make([]string, len(info.Members))
	copy(members, info.Members)
	return &ldapclient.GroupInfo{
		Name:    info.Name,
		GID:     info.GID,
		SID:     info.SID,
		Members: members,
		DN:      info.DN,
	}
}

// getUserByName tries LDAP client first, falls back to ADClient
func (h *Handler) getUserByName(username string) (*ldapclient.UserInfo, error) {
	if h.ldapClient != nil {
		info, err := h.ldapClient.GetUserByName(username)
		return convertLDAPUserInfo(info), err
	}
	return h.adClient.GetUserByName(username)
}

// getUserByUID tries LDAP client first, falls back to ADClient
func (h *Handler) getUserByUID(uid uint32) (*ldapclient.UserInfo, error) {
	if h.ldapClient != nil {
		info, err := h.ldapClient.GetUserByUID(uid)
		return convertLDAPUserInfo(info), err
	}
	return h.adClient.GetUserByUID(uid)
}

// getGroupByName tries LDAP client first, falls back to ADClient
func (h *Handler) getGroupByName(groupname string) (*ldapclient.GroupInfo, error) {
	if h.ldapClient != nil {
		info, err := h.ldapClient.GetGroupByName(groupname)
		return convertLDAPGroupInfo(info), err
	}
	return h.adClient.GetGroupByName(groupname)
}

// getGroupByGID tries LDAP client first, falls back to ADClient
func (h *Handler) getGroupByGID(gid uint32) (*ldapclient.GroupInfo, error) {
	if h.ldapClient != nil {
		info, err := h.ldapClient.GetGroupByGID(gid)
		return convertLDAPGroupInfo(info), err
	}
	return h.adClient.GetGroupByGID(gid)
}

// authenticateUser tries LDAP client first, falls back to ADClient
func (h *Handler) authenticateUser(username, password string) error {
	if h.ldapClient != nil {
		return h.ldapClient.Authenticate(username, password)
	}
	return h.adClient.AuthenticateUser(username, password)
}

// getNetbiosName tries LDAP client first, falls back to ADClient
func (h *Handler) getNetbiosName() (string, error) {
	if h.ldapClient != nil {
		return h.ldapClient.GetNetbiosName()
	}
	return h.getNetbiosName()
}

// getDomainSID tries LDAP client first, falls back to ADClient
func (h *Handler) getDomainSID() (string, error) {
	if h.ldapClient != nil {
		return h.ldapClient.GetDomainSID()
	}
	return h.getDomainSID()
}

// getForestName tries LDAP client first, falls back to ADClient
func (h *Handler) getForestName() (string, error) {
	if h.ldapClient != nil {
		return h.ldapClient.GetForestName()
	}
	return h.getForestName()
}

// getDomainGUID tries LDAP client first, falls back to ADClient
func (h *Handler) getDomainGUID(dnsDomain string) (string, error) {
	if h.ldapClient != nil {
		return h.ldapClient.GetDomainGUID(dnsDomain)
	}
	return h.getDomainGUID(dnsDomain)
}

// getTrustedDomainGUID tries LDAP client first, falls back to ADClient
func (h *Handler) getTrustedDomainGUID(dnsDomain string) (string, error) {
	if h.ldapClient != nil {
		return h.ldapClient.GetTrustedDomainGUID(dnsDomain)
	}
	return h.getTrustedDomainGUID(dnsDomain)
}

// listSites tries LDAP client first, falls back to ADClient
func (h *Handler) listSites() ([]string, error) {
	if h.ldapClient != nil {
		return h.ldapClient.ListSites()
	}
	return h.listSites()
}

// getTrustedDomainSites tries LDAP client first, falls back to ADClient
func (h *Handler) getTrustedDomainSites(dnsDomain string) ([]string, error) {
	if h.ldapClient != nil {
		return h.ldapClient.GetTrustedDomainSites(dnsDomain)
	}
	return h.getTrustedDomainSites(dnsDomain)
}

// detectClientSiteBySubnet tries LDAP client first, falls back to ADClient
func (h *Handler) detectClientSiteBySubnet(ip net.IP) (string, error) {
	if h.ldapClient != nil {
		return h.ldapClient.DetectClientSiteBySubnet(ip)
	}
	return h.detectClientSiteBySubnet(ip)
}

// getClientSiteWithFallback tries LDAP client first, falls back to ADClient
func (h *Handler) getClientSiteWithFallback(clientAddr string) (string, string, error) {
	if h.ldapClient != nil {
		return h.ldapClient.GetClientSiteWithFallback(clientAddr)
	}
	return h.getClientSiteWithFallback(clientAddr)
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

	case protocol.WINBINDD_DSGETDCNAME:
		return h.handleDsGetDCName(req)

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
		name, err := h.getNetbiosName()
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
		name, err := h.getNetbiosName()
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
		sid, err := h.getDomainSID()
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

// handleGetDCName returns a domain controller's name and IP address for a domain
// This command returns the name and address of one accessible DC for the given domain.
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

	// Use the first cached DC
	dcName := dcs[0].Name
	dcIP := dcs[0].IP

	// Build DC info structure
	dcInfo := protocol.WinbinddDCInfo{
		NumDCs: 1, // We're returning info for 1 DC
	}

	buf := new(bytes.Buffer)
	if err := binary.Write(buf, binary.LittleEndian, dcInfo); err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, err
	}
	copy(resp.Data[:], buf.Bytes())

	// Add DC name and IP as newline-terminated strings in extra data
	extraBuf := new(bytes.Buffer)
	extraBuf.WriteString(dcName)
	extraBuf.WriteByte('\n')
	extraBuf.WriteString(dcIP)
	extraBuf.WriteByte('\n')
	extraBuf.WriteByte(0) // Final null terminator

	resp.ExtraData = extraBuf.Bytes()

	log.Printf("GetDCName requested for domain: %s, returning DC: %s (%s)", domainRequested, dcName, dcIP)

	return resp, nil
}

// handleDsGetDCName handles WINBINDD_DSGETDCNAME requests, returning comprehensive domain controller information
// including GUID, forest name, sites, and client site using cached metadata
func (h *Handler) handleDsGetDCName(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	// Extract the domain name from the request Data field
	// DSGETDCNAME passes domain_name in data.dsgetdcname.domain_name (offset 0 in Data field)
	domainRequested := protocol.ExtractString(req.Data[0:256])
	if domainRequested == "" {
		// Fall back to request-level domain if available
		domainRequested = protocol.ExtractString(req.Domain[:])
	}
	if domainRequested == "" {
		// If domain is not in request, use the machine's primary domain
		// This matches Samba's behavior when winbindd is configured for a specific domain
		domainRequested = h.dnsDomain
		if domainRequested == "" {
			log.Printf("DsGetDCName: no domain specified in request and no primary domain configured")
			return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, nil
		}
		log.Printf("DsGetDCName: using primary domain from config: %s", domainRequested)
	}
	log.Printf("DsGetDCName: extracted domain: '%s'", domainRequested)

	// Normalize the domain for lookup (lowercase, no trailing dot)
	domainKey := normalizeDomainKey(domainRequested)

	// Get the cached domain info
	info := h.getDomainInfoSnapshot(domainKey)

	// Normalize the domain for lookup
	normalizedDomain := h.normalizeDomainForLookup(domainRequested)

	// If domain info is empty, try to use the requested domain or primary domain as fallback
	if info.GUID == "" {
		// Use the requested domain as forest name if not cached
		if info.Forest == "" {
			info.Forest = normalizedDomain
			if normalizedDomain == "" {
				info.Forest = h.dnsDomain
			}
		}
		log.Printf("DsGetDCName: using fallback domain info for %s (forest=%s)", normalizedDomain, info.Forest)
	}

	// Use cached DC info for the domain if available
	dcs := h.getDCsFromCache(normalizedDomain)

	// If no DCs found in cache, try to lookup live or use primary domain as fallback
	if len(dcs) == 0 {
		log.Printf("DsGetDCName: no cached DC information for domain: %s", domainRequested)

		// Try to do a live lookup of DCs for this domain
		liveDCs := h.lookupDomainDCs(normalizedDomain)
		if len(liveDCs) > 0 {
			log.Printf("DsGetDCName: found %d DCs via live lookup for domain: %s", len(liveDCs), normalizedDomain)
			dcs = liveDCs
		} else {
			// Try to use the domain controller from the primary domain as fallback
			if h.dnsDomain != "" && h.dnsDomain != normalizedDomain {
				log.Printf("DsGetDCName: no DCs found for %s, trying primary domain: %s", domainRequested, h.dnsDomain)
				primaryKey := normalizeDomainKey(h.dnsDomain)
				dcs = h.getDCsFromCache(primaryKey)

				// If primary domain cache is also empty, try live lookup
				if len(dcs) == 0 {
					dcs = h.lookupDomainDCs(primaryKey)
					if len(dcs) > 0 {
						log.Printf("DsGetDCName: found %d DCs via live lookup for primary domain: %s", len(dcs), primaryKey)
					}
				}
			}
		}

		if len(dcs) == 0 {
			log.Printf("DsGetDCName: no DC information available for domain: %s (no cache, no live lookup)", domainRequested)
			return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, nil
		}
	}

	// Use the first cached DC
	dcName := dcs[0].Name
	dcIP := dcs[0].IP

	// Prepare the response using fstring fields in Data buffer
	// Response format matches struct in DSGETDCNAME_PROTOCOL.md:
	// dc_unc (256), dc_address (256), dc_address_type (4), domain_guid (256),
	// domain_name (256), forest_name (256), dc_flags (4), dc_site_name (256), client_site_name (256)

	buf := new(bytes.Buffer)

	// dc_unc: UNC name with leading backslashes (e.g., "\\DC01")
	dcUNC := dcName
	if !strings.HasPrefix(dcUNC, "\\\\") {
		dcUNC = "\\\\" + dcUNC
	}
	dcUNCBytes := make([]byte, 256)
	copy(dcUNCBytes, dcUNC)
	buf.Write(dcUNCBytes)

	// dc_address: IP address or UNC name (also with backslash prefix)
	dcAddress := dcIP
	if !strings.HasPrefix(dcAddress, "\\\\") {
		// Always prepend backslashes for consistency with dc_unc format
		dcAddress = "\\\\" + dcAddress
	}
	dcAddressBytes := make([]byte, 256)
	copy(dcAddressBytes, dcAddress)
	buf.Write(dcAddressBytes)

	// dc_address_type: 1 for INET (IP), 2 for NETBIOS
	addrType := uint32(1) // INET - IP address
	if !isValidIP(dcIP) {
		addrType = 2 // NETBIOS
	}
	binary.Write(buf, binary.LittleEndian, addrType)

	// domain_guid: use cached GUID (UUID format like "12345678-1234-5678-1234-567812345678")
	guidBytes := make([]byte, 256)
	copy(guidBytes, info.GUID)
	buf.Write(guidBytes)

	// domain_name: original domain name as requested
	domainNameBytes := make([]byte, 256)
	copy(domainNameBytes, domainRequested)
	buf.Write(domainNameBytes)

	// forest_name: use cached forest name
	forestNameBytes := make([]byte, 256)
	copy(forestNameBytes, info.Forest)
	buf.Write(forestNameBytes)

	// dc_flags: DC server capability flags
	// Default flags indicate a full featured DC with AD support
	dcFlags := uint32(0xe003f1fc) // GC | LDAP | DS | KDC | TIMESERV | CLOSEST | WRITABLE | etc.
	binary.Write(buf, binary.LittleEndian, dcFlags)

	// dc_site_name: site where DC is located (use first site or empty)
	dcSiteBytes := make([]byte, 256)
	if len(info.Sites) > 0 {
		copy(dcSiteBytes, info.Sites[0])
	}
	buf.Write(dcSiteBytes)

	// client_site_name: site where client is located
	clientSiteBytes := make([]byte, 256)
	copy(clientSiteBytes, info.ClientSite)
	buf.Write(clientSiteBytes)

	// Copy serialized response to Data buffer (first 2560 bytes fit in 4000-byte buffer)
	respData := buf.Bytes()
	if len(respData) > len(resp.Data) {
		respData = respData[:len(resp.Data)]
	}
	copy(resp.Data[:], respData)

	log.Printf("DsGetDCName requested for domain: %s, returning: dc_unc=%s, guid=%s, forest=%s, client_site=%s",
		domainRequested, dcUNC, info.GUID, info.Forest, info.ClientSite)

	return resp, nil
}

// isValidIP checks if a string is a valid IPv4 or IPv6 address
func isValidIP(ip string) bool {
	return net.ParseIP(ip) != nil
}

func getLocalIPv4() (net.IP, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			ip = ip.To4()
			if ip == nil {
				continue
			}
			if ip.IsGlobalUnicast() {
				return ip, nil
			}
		}
	}
	return nil, fmt.Errorf("no suitable IPv4 address found")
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

type domainInfoTarget struct {
	domain string
	online bool
	joined bool
}

func (h *Handler) backgroundDomainInfoScanner() {
	if h.adClient == nil {
		log.Printf("Domain info scanner disabled: AD client is nil")
		return
	}

	log.Printf("Starting domain info scanner (site refresh interval: %d minutes)", h.config.Domain.SiteRescanMins)

	if len(h.getTrustDomainsFromCache()) == 0 {
		h.scanTrustDomains()
	}

	h.refreshDomainInfo()

	interval := time.Duration(h.config.Domain.SiteRescanMins) * time.Minute
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			log.Printf("Refreshing domain site info (interval: %d minutes)", h.config.Domain.SiteRescanMins)
			h.refreshDomainInfo()
		case <-h.domainInfoStopChan:
			log.Printf("Stopping domain info scanner")
			return
		}
	}
}

func (h *Handler) refreshDomainInfo() {
	targets := h.getDomainsForInfoLookup()
	if len(targets) == 0 {
		log.Printf("No domains available for domain info lookup")
		return
	}

	interval := time.Duration(h.config.Domain.SiteRescanMins) * time.Minute
	var wg sync.WaitGroup
	for _, target := range targets {
		wg.Add(1)
		go func(t domainInfoTarget) {
			defer wg.Done()
			h.refreshDomainInfoForDomain(t, interval)
		}(target)
	}

	wg.Wait()
}

func (h *Handler) refreshDomainInfoForDomain(target domainInfoTarget, siteInterval time.Duration) {
	key := normalizeDomainKey(target.domain)
	if key == "" {
		return
	}

	snapshot := h.getDomainInfoSnapshot(key)

	if !snapshot.GUIDFetched {
		var guid string
		var err error
		if target.joined {
			guid, err = h.getDomainGUID(target.domain)
		} else {
			guid, err = h.getTrustedDomainGUID(target.domain)
		}
		if err != nil {
			log.Printf("Failed to fetch domain GUID for %s: %v", target.domain, err)
		} else {
			h.updateDomainInfo(key, func(info *domainInfo) {
				info.GUID = guid
				info.GUIDFetched = true
			})
			log.Printf("Cached domain GUID: domain=%s guid=%s", target.domain, guid)
		}
	}

	if !snapshot.ForestFetched {
		forest := ""
		if target.joined {
			localForest, err := h.getForestName()
			if err != nil {
				log.Printf("Failed to fetch forest name for %s: %v", target.domain, err)
			} else {
				forest = localForest
			}
		} else {
			localForest, err := h.getForestName()
			if err != nil {
				log.Printf("Failed to fetch local forest name for %s: %v", target.domain, err)
			} else if localForest != "" && strings.HasSuffix(strings.ToLower(target.domain), strings.ToLower(localForest)) {
				forest = localForest
			} else {
				forest = target.domain
			}
		}

		if forest != "" {
			h.updateDomainInfo(key, func(info *domainInfo) {
				info.Forest = forest
				info.ForestFetched = true
			})
			log.Printf("Cached forest name: domain=%s forest=%s", target.domain, forest)
		}
	}

	if !target.online {
		return
	}

	if !snapshot.SitesLastScan.IsZero() && time.Since(snapshot.SitesLastScan) < siteInterval {
		return
	}

	var sites []string
	var err error
	if target.joined {
		sites, err = h.listSites()
	} else {
		sites, err = h.getTrustedDomainSites(target.domain)
	}
	if err != nil {
		log.Printf("Failed to list sites for %s: %v", target.domain, err)
		return
	}

	clientSite := ""
	method := "none"
	subnetDetect := func() {
		if ip, err := getLocalIPv4(); err == nil {
			if site, err := h.detectClientSiteBySubnet(ip); err == nil {
				clientSite = site
				method = "SUBNET"
				log.Printf("Detected client site for %s via subnet match (%s): %s", target.domain, ip.String(), clientSite)
			} else {
				log.Printf("Subnet site detection failed for %s (%s): %v", target.domain, ip.String(), err)
			}
		} else {
			log.Printf("Subnet site detection skipped for %s: %v", target.domain, err)
		}
	}
	if target.joined {
		if h.config.Domain.EnableCLDAP {
			// Try to detect client site using CLDAP first, then fall back to LDAP
			// Attempt to determine local IP address for better site detection
			// by connecting to the AD server and checking the local address
			var localAddr string

			// Get local address from hostname resolution or use empty string
			// The CLDAP code will handle it appropriately
			if hostname, err := os.Hostname(); err == nil {
				// Try to resolve hostname to get local IP (using cached lookup)
				if addrs, err := ldapclient.LookupHostCached(hostname); err == nil && len(addrs) > 0 {
					localAddr = addrs[0]
				}
			}

			method, clientSite, err = h.getClientSiteWithFallback(localAddr)
			if err != nil {
				log.Printf("Failed to fetch client site name for %s (tried: %s): %v", target.domain, method, err)
			} else if clientSite != "" {
				log.Printf("Detected client site for %s via %s: %s", target.domain, method, clientSite)
			}

			if clientSite == "" {
				subnetDetect()
			}
		} else {
			log.Printf("CLDAP site detection disabled; using subnet scan for %s", target.domain)
			subnetDetect()
		}
	}

	if target.joined && clientSite != "" {
		ldapclient.SetDomainSitePreference(target.domain, clientSite)
	}

	updatedAt := time.Now()
	h.updateDomainInfo(key, func(info *domainInfo) {
		info.Sites = sites
		info.ClientSite = clientSite
		info.SitesLastScan = updatedAt
	})
	log.Printf("Cached domain sites: domain=%s sites=%v client_site=%s (detected via %s)", target.domain, sites, clientSite, method)
}

func (h *Handler) getDomainsForInfoLookup() []domainInfoTarget {
	seen := make(map[string]domainInfoTarget)

	if h.dnsDomain != "" {
		key := normalizeDomainKey(h.dnsDomain)
		seen[key] = domainInfoTarget{domain: h.dnsDomain, online: true, joined: true}
	}

	trusted := h.getTrustDomainsFromCache()
	for _, td := range trusted {
		if td.DNSDomain == "" {
			continue
		}
		key := normalizeDomainKey(td.DNSDomain)
		if existing, ok := seen[key]; ok {
			existing.online = existing.online || td.Online
			seen[key] = existing
			continue
		}
		seen[key] = domainInfoTarget{domain: td.DNSDomain, online: td.Online, joined: false}
	}

	result := make([]domainInfoTarget, 0, len(seen))
	for _, target := range seen {
		result = append(result, target)
	}

	return result
}

func (h *Handler) getDomainInfoSnapshot(domainKey string) domainInfo {
	h.domainInfoCacheMu.RLock()
	defer h.domainInfoCacheMu.RUnlock()

	info, ok := h.domainInfoCache[domainKey]
	if !ok || info == nil {
		return domainInfo{}
	}

	snapshot := *info
	snapshot.Sites = append([]string(nil), info.Sites...)
	return snapshot
}

func (h *Handler) updateDomainInfo(domainKey string, update func(*domainInfo)) {
	h.domainInfoCacheMu.Lock()
	defer h.domainInfoCacheMu.Unlock()

	info, ok := h.domainInfoCache[domainKey]
	if !ok || info == nil {
		info = &domainInfo{}
		h.domainInfoCache[domainKey] = info
	}
	update(info)
}

func normalizeDomainKey(domain string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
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

	userInfo, err := h.getUserByName(username)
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

	userInfo, err := h.getUserByUID(uid)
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

	groupInfo, err := h.getGroupByName(groupname)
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

	groupInfo, err := h.getGroupByGID(gid)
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

	err := h.authenticateUser(username, password)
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
		name, err := h.getNetbiosName()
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
		sid, err := h.getDomainSID()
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
