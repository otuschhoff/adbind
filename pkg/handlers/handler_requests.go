package handlers

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"

	"github.com/otuschhoff/adbind/pkg/logging"

	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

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

	case protocol.WINBINDD_SETGRENT:
		return h.handleNoop(req)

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
		logging.Infof("Unhandled command: %d", req.Cmd)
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

	logging.Infof("Interface version requested: %d", version)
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

	if !h.netbiosNameFetched && (h.domainObj != nil || h.adClient != nil) {
		// Fetch and cache the netbios name from AD
		name, err := h.getNetbiosName()
		h.netbiosNameFetched = true
		if err != nil {
			h.netbiosNameErr = err
			logging.Infof("Failed to fetch netbios domain name from AD: %v", err)
		} else {
			h.netbiosNameCache = name
		}
	}

	// Use cached netbios name if available, otherwise fall back to configured domain
	if h.netbiosNameCache != "" {
		netbiosName = h.netbiosNameCache
	} else if h.netbiosNameErr != nil {
		// If we had an error fetching, fall back to configured domain
		logging.Infof("Using configured domain name due to AD fetch error: %v", h.netbiosNameErr)
		netbiosName = h.domain
	} else {
		// If no AD client or haven't tried yet, use configured domain
		netbiosName = h.domain
	}

	protocol.SetString(resp.Data[:], netbiosName)
	logging.Infof("Domain name requested: %s", netbiosName)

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
			logging.Infof("Failed to fetch netbios domain name from AD: %v", err)
		} else {
			h.netbiosNameCache = name
		}
	}

	// Use cached netbios name if available, otherwise fall back to configured domain
	if h.netbiosNameCache != "" {
		netbiosName = h.netbiosNameCache
	} else if h.netbiosNameErr != nil {
		// If we had an error fetching, fall back to configured domain
		logging.Infof("Using configured domain name due to AD fetch error: %v", h.netbiosNameErr)
		netbiosName = h.domain
	} else {
		// If no AD client or haven't tried yet, use configured domain
		netbiosName = h.domain
	}

	// Try to get domain SID from AD (with caching)
	var domainSID string
	if !h.domainSIDFetched && (h.domainObj != nil || h.adClient != nil) {
		sid, err := h.getDomainSID()
		h.domainSIDFetched = true
		if err != nil {
			h.domainSIDErr = err
			logging.Infof("Failed to fetch domain SID from AD: %v", err)
		} else {
			h.domainSIDCache = sid
		}
	}

	if h.domainSIDCache != "" {
		domainSID = h.domainSIDCache
	} else if h.domainSIDErr != nil {
		logging.Infof("Using empty domain SID due to AD fetch error: %v", h.domainSIDErr)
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
	logging.Infof("Domain info requested: %s (%s)", netbiosName, h.dnsDomain)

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
		logging.Infof("No cached DC information available for domain: %s (lookup=%s)", domainRequested, lookupDomain)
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

	logging.Infof("GetDCName requested for domain: %s, returning DC: %s (%s)", domainRequested, dcName, dcIP)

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
			logging.Infof("DsGetDCName: no domain specified in request and no primary domain configured")
			return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, nil
		}
		logging.Infof("DsGetDCName: using primary domain from config: %s", domainRequested)
	}
	logging.Infof("DsGetDCName: extracted domain: '%s'", domainRequested)

	// Normalize the domain for lookup
	normalizedDomain := h.normalizeDomainForLookup(domainRequested)

	// Get cached domain info using normalized lookup key so trusted short names
	// (e.g. NETBIOS aliases) resolve to the canonical DNS domain cache entry.
	info := h.getDomainInfoSnapshot(normalizedDomain)

	// If domain info is empty, try to use the requested domain or primary domain as fallback
	if info.GUID == "" {
		// Use the requested domain as forest name if not cached
		if info.Forest == "" {
			info.Forest = normalizedDomain
			if normalizedDomain == "" {
				info.Forest = h.dnsDomain
			}
		}
		logging.Infof("DsGetDCName: using fallback domain info for %s (forest=%s)", normalizedDomain, info.Forest)
	}

	// Use cached DC info for the domain if available
	dcs := h.getDCsFromCache(normalizedDomain)

	// If no DCs found, try primary domain fallback.
	if len(dcs) == 0 {
		logging.Infof("DsGetDCName: no DC information for domain: %s", domainRequested)
		if h.dnsDomain != "" && h.dnsDomain != normalizedDomain {
			logging.Infof("DsGetDCName: trying primary domain fallback: %s", h.dnsDomain)
			primaryKey := normalizeDomainKey(h.dnsDomain)
			dcs = h.getDCsFromCache(primaryKey)
		}

		if len(dcs) == 0 {
			logging.Infof("DsGetDCName: no DC information available for domain: %s", normalizedDomain)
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

	logging.Infof("DsGetDCName requested for domain: %s, returning: dc_unc=%s, guid=%s, forest=%s, client_site=%s",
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

	logging.Infof("Looking up user: %s", username)

	userInfo, err := h.getUserByName(username)
	if err != nil {
		logging.Infof("User lookup failed for %s: %v", username, err)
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
	logging.Infof("DEBUG: Serialized passwd is %d bytes", len(serialized))
	logging.Infof("DEBUG: passwd.PWUID=%d at bytes 512-515: %v", passwd.PWUID, serialized[512:516])
	logging.Infof("DEBUG: passwd.PWGID=%d at bytes 516-519: %v", passwd.PWGID, serialized[516:520])

	// Copy serialized data to response
	copy(resp.Data[:], serialized)

	logging.Infof("User found: %s (UID: %d, GID: %d)", userInfo.Username, userInfo.UID, userInfo.GID)

	return resp, nil
}

// handleGetPwUid looks up user information by POSIX UID.
// It queries Active Directory and returns passwd structure data.
func (h *Handler) handleGetPwUid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	uid := binary.LittleEndian.Uint32(req.User[40:44])
	if uid == 0 {
		uid = req.UID
	}

	logging.Infof("Looking up user by UID: %d", uid)

	userInfo, err := h.getUserByUID(uid)
	if err != nil {
		logging.Infof("User lookup by UID failed for %d: %v", uid, err)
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

	logging.Infof("User found by UID: %s (UID: %d)", userInfo.Username, uid)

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

	logging.Infof("Looking up group: %s", groupname)

	groupInfo, err := h.getGroupByName(groupname)
	if err != nil {
		logging.Infof("Group lookup failed for %s: %v", groupname, err)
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

	logging.Infof("Group found: %s (GID: %d, members: %d)", groupInfo.Name, groupInfo.GID, len(groupInfo.Members))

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
		logging.Infof("Invalid GID in request")
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, fmt.Errorf("invalid GID")
	}

	logging.Infof("Looking up group by GID: %d", gid)

	groupInfo, err := h.getGroupByGID(gid)
	if err != nil {
		logging.Infof("Group lookup by GID failed for %d: %v", gid, err)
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

	logging.Infof("Group found: %s (GID: %d, members: %d)", groupInfo.Name, groupInfo.GID, len(groupInfo.Members))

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

	logging.Infof("PAM authentication request for user: %s", username)

	err := h.authenticateUser(username, password)
	if err != nil {
		logging.Infof("Authentication failed for %s: %v", username, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, err
	}

	logging.Infof("Authentication successful for user: %s", username)

	return &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}, nil
}

// handleListUsers returns a comma-separated list of all Active Directory users.
// The list is returned in the ExtraData field of the response.
func (h *Handler) handleListUsers(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	logging.Infof("Listing all users")

	users, err := h.listUsers()
	if err != nil {
		logging.Infof("Failed to list users: %v", err)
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

	logging.Infof("Listed %d users", len(users))

	return resp, nil
}

// handleListGroups returns a comma-separated list of all Active Directory groups.
// The list is returned in the ExtraData field of the response.
func (h *Handler) handleListGroups(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	logging.Infof("Listing all groups")

	groups, err := h.listGroups()
	if err != nil {
		logging.Infof("Failed to list groups: %v", err)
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

	logging.Infof("Listed %d groups", len(groups))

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

	logging.Infof("Getting groups for user: %s", username)

	gids, err := h.getUserGroups(username)
	if err != nil {
		logging.Infof("Failed to get groups for %s: %v", username, err)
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

	logging.Infof("Found %d groups for user %s: %v", len(gids), username, gids)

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

	logging.Infof("Getting SIDs for user: %s", username)

	// Get user info to get user SID
	userInfo, err := h.getUserByName(username)
	if err != nil {
		logging.Infof("Failed to get user info for %s: %v", username, err)
		return &protocol.WinbinddResponse{
			Result: protocol.WINBINDD_ERROR,
		}, err
	}

	// Get user's groups
	gids, err := h.getUserGroups(username)
	if err != nil {
		logging.Infof("Failed to get groups for %s: %v", username, err)
		return &protocol.WinbinddResponse{
			Result: protocol.WINBINDD_ERROR,
		}, err
	}

	// Build SID list: user SID + group SIDs
	var sidList strings.Builder
	sidList.WriteString(userInfo.SID)

	for _, gid := range gids {
		groupSid, err := h.gidToSID(gid)
		if err == nil {
			sidList.WriteString("\n")
			sidList.WriteString(groupSid)
		}
	}

	resp := &protocol.WinbinddResponse{
		Result:    protocol.WINBINDD_OK,
		ExtraData: []byte(sidList.String()),
	}

	logging.Infof("Found %d SIDs for user %s", 1+len(gids), username)

	return resp, nil
}

// handleLookupSid converts a Windows SID to an account name.
func (h *Handler) handleLookupSid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	sid := protocol.ExtractString(req.Data[:])

	logging.Infof("Looking up SID: %s", sid)

	name, accountType, err := h.lookupSID(sid)
	if err != nil {
		logging.Infof("SID lookup failed for %s: %v", sid, err)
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

	logging.Infof("SID %s resolved to %s (type %d)", sid, fullName, accountType)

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

	logging.Infof("Looking up name: %s", name)

	sid, accountType, err := h.lookupName(name)
	if err != nil {
		logging.Infof("Name lookup failed for %s: %v", name, err)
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

	logging.Infof("Name %s resolved to SID %s (type %d)", name, sid, accountType)

	return resp, nil
}

// handleSidToUid converts a Windows SID to a Unix UID.
func (h *Handler) handleSidToUid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	sid := protocol.ExtractString(req.Data[:])

	logging.Infof("Converting SID to UID: %s", sid)

	uid, err := h.sidToUID(sid)
	if err != nil {
		logging.Infof("SID to UID conversion failed for %s: %v", sid, err)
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

	logging.Infof("SID %s converted to UID %d", sid, uid)

	return resp, nil
}

// handleSidToGid converts a Windows SID to a Unix GID.
func (h *Handler) handleSidToGid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	sid := protocol.ExtractString(req.Data[:])

	logging.Infof("Converting SID to GID: %s", sid)

	gid, err := h.sidToGID(sid)
	if err != nil {
		logging.Infof("SID to GID conversion failed for %s: %v", sid, err)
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

	logging.Infof("SID %s converted to GID %d", sid, gid)

	return resp, nil
}

// handleUidToSid converts a Unix UID to a Windows SID.
func (h *Handler) handleUidToSid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	uid := req.UID

	logging.Infof("Converting UID to SID: %d", uid)

	sid, err := h.uidToSID(uid)
	if err != nil {
		logging.Infof("UID to SID conversion failed for %d: %v", uid, err)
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

	logging.Infof("UID %d converted to SID %s", uid, sid)

	return resp, nil
}

// handleGidToSid converts a Unix GID to a Windows SID.
func (h *Handler) handleGidToSid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	gid := req.GID

	logging.Infof("Converting GID to SID: %d", gid)

	sid, err := h.gidToSID(gid)
	if err != nil {
		logging.Infof("GID to SID conversion failed for %d: %v", gid, err)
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

	logging.Infof("GID %d converted to SID %s", gid, sid)

	return resp, nil
}

// handleAllocateUid allocates a new UID from the ID pool.
// This is typically used when creating new users dynamically.
// For now, we return an error as dynamic UID allocation is not supported.
func (h *Handler) handleAllocateUid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	logging.Infof("UID allocation requested (not supported)")

	return &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_ERROR,
		StructVersion: 2,
	}, fmt.Errorf("dynamic UID allocation not supported")
}

// handleAllocateGid allocates a new GID from the ID pool.
// This is typically used when creating new groups dynamically.
// For now, we return an error as dynamic GID allocation is not supported.
func (h *Handler) handleAllocateGid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	logging.Infof("GID allocation requested (not supported)")

	return &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_ERROR,
		StructVersion: 2,
	}, fmt.Errorf("dynamic GID allocation not supported")
}

// handleCheckMachineAccount verifies if the machine account can be resolved.
// It checks that both the domain SID and the local computer SID are available.
func (h *Handler) handleCheckMachineAccount(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	logging.Infof("Machine account check requested")
	if h.config == nil {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, fmt.Errorf("handler config is required")
	}

	domainSID, err := h.getDomainSID()
	if err != nil || strings.TrimSpace(domainSID) == "" {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, fmt.Errorf("machine account check failed: domain SID unavailable: %w", err)
	}

	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = h.domain
	} else if idx := strings.Index(hostname, "."); idx != -1 {
		hostname = hostname[:idx]
	}

	computerSID, err := h.getComputerSID(strings.ToUpper(hostname))
	if err != nil || strings.TrimSpace(computerSID) == "" {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, fmt.Errorf("machine account check failed: computer SID unavailable: %w", err)
	}

	logging.Infof("Machine account check ok: domainSID=%s computerSID=%s", domainSID, computerSID)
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
func (h *Handler) handleGetGrEnt(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	logging.Infof("Group enumeration requested (use LIST_GROUPS instead)")

	groups, err := h.enumerateGroups()
	if err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, err
	}

	resp, packErr := packGroupEnumeration(groups)
	if packErr != nil {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, packErr
	}
	return resp, nil
}

// handleGetPwEnt returns the next passwd entry for enumeration.
// This is used by getpwent() to iterate through all users.
func (h *Handler) handleGetPwEnt(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	logging.Infof("User enumeration requested (use LIST_USERS instead)")

	users, err := h.enumerateUsers()
	if err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, err
	}

	resp, packErr := packUserEnumeration(users)
	if packErr != nil {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, packErr
	}
	return resp, nil
}

func (h *Handler) enumerateUsers() ([]*ldapclient.UserInfo, error) {
	return h.listUsers()
}

func (h *Handler) enumerateGroups() ([]*ldapclient.GroupInfo, error) {
	return h.listGroups()
}

func packUserEnumeration(users []*ldapclient.UserInfo) (*protocol.WinbinddResponse, error) {
	buf := new(bytes.Buffer)
	for _, user := range users {
		if user == nil {
			continue
		}
		passwd := protocol.Winpasswd{PWUID: user.UID, PWGID: user.GID}
		protocol.SetString(passwd.PWName[:], user.Username)
		protocol.SetString(passwd.PWPasswd[:], "x")
		protocol.SetString(passwd.PWGecos[:], user.Gecos)
		protocol.SetString(passwd.PWDir[:], user.HomeDirectory)
		protocol.SetString(passwd.PWShell[:], user.Shell)
		if err := binary.Write(buf, binary.LittleEndian, passwd); err != nil {
			return nil, err
		}
	}

	resp := &protocol.WinbinddResponse{Result: protocol.WINBINDD_OK, StructVersion: 2, ExtraData: buf.Bytes()}
	binary.LittleEndian.PutUint32(resp.Data[0:4], uint32(len(users)))
	return resp, nil
}

func packGroupEnumeration(groups []*ldapclient.GroupInfo) (*protocol.WinbinddResponse, error) {
	buf := new(bytes.Buffer)
	for _, group := range groups {
		if group == nil {
			continue
		}
		entry := protocol.Wingroup{GRGID: group.GID, NumGrMem: uint32(len(group.Members))}
		protocol.SetString(entry.GRName[:], group.Name)
		protocol.SetString(entry.GRPasswd[:], "x")
		if err := binary.Write(buf, binary.LittleEndian, entry); err != nil {
			return nil, err
		}
	}

	resp := &protocol.WinbinddResponse{Result: protocol.WINBINDD_OK, StructVersion: 2, ExtraData: buf.Bytes()}
	binary.LittleEndian.PutUint32(resp.Data[0:4], uint32(len(groups)))
	return resp, nil
}

// handleListTrustDom returns a list of trusted domains in the proper order:
// 1. BUILTIN
// 2. Local machine NetBIOS domain
// 3. Domain we're joined to (configured domain)
// 4. Online trusted/routed domains
// 5. Offline trusted/routed domains
func (h *Handler) handleListTrustDom(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	logging.Infof("Listing trusted domains")

	// Try to get the netbios domain name from AD (with caching)
	var netbiosName string
	if !h.netbiosNameFetched && (h.domainObj != nil || h.adClient != nil) {
		name, err := h.getNetbiosName()
		h.netbiosNameFetched = true
		if err != nil {
			h.netbiosNameErr = err
			logging.Infof("Failed to fetch netbios domain name from AD: %v", err)
		} else {
			h.netbiosNameCache = name
		}
	}

	if h.netbiosNameCache != "" {
		netbiosName = h.netbiosNameCache
	} else if h.netbiosNameErr != nil {
		logging.Infof("Using configured domain name due to AD fetch error: %v", h.netbiosNameErr)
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
	if !h.domainSIDFetched && (h.domainObj != nil || h.adClient != nil) {
		sid, err := h.getDomainSID()
		h.domainSIDFetched = true
		if err != nil {
			h.domainSIDErr = err
			logging.Infof("Failed to fetch domain SID from AD: %v", err)
		} else {
			h.domainSIDCache = sid
		}
	}

	if h.domainSIDCache != "" {
		domainSID = h.domainSIDCache
	} else if h.domainSIDErr != nil {
		logging.Infof("Using empty domain SID due to AD fetch error: %v", h.domainSIDErr)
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
			} else {
				if sid, err := h.getComputerSID(hostname); err == nil {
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

	logging.Infof("Listed %d trusted domains", len(entries))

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

	logging.Infof("Looking up user by SID: %s", sid)

	userInfo, err := h.getUserBySID(sid)
	if err != nil {
		logging.Infof("User lookup by SID failed for %s: %v", sid, err)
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

	logging.Infof("User found by SID: %s (UID: %d, GID: %d)", userInfo.Username, userInfo.UID, userInfo.GID)

	return resp, nil
}
