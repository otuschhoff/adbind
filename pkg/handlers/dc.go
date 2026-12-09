package handlers

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strings"

	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

// handlePingDC returns the currently selected/known DC for the requested domain.
// The response shape follows observed WINBINDD_PING_DC captures: empty fixed data
// and a NUL-terminated DC name in extra_data.
func (h *Handler) handlePingDC(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	if h.domainObj == nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, errors.New("domain object is required")
	}

	domainRequested := protocol.ExtractString(req.Domain[:])
	dcs := h.domainObj.GetDCs(domainRequested, h.config.Domain.NetbiosName)
	if len(dcs) == 0 {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, fmt.Errorf("no DC information available for domain: %s", domainRequested)
	}

	dcName := strings.TrimSpace(dcs[0].Name)
	if dcName == "" {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, fmt.Errorf("empty DC name for domain: %s", domainRequested)
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
		ExtraData:     append([]byte(dcName), 0),
	}

	h.logger.Infof("PingDC requested for domain %s, returning dc=%s", domainRequested, dcName)
	return resp, nil
}

// handleInterfaceVersion returns the winbind interface version
func (h *Handler) handleInterfaceVersion(_ *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}

	// Return interface version as a 32-bit integer in the data field.
	version := h.protocolVersion
	if version == 0 {
		version = int(protocol.DefaultProtocolVersion)
	}
	binary.LittleEndian.PutUint32(resp.Data[0:4], uint32(version))

	h.logger.Infof("Interface version requested: %d", version)
	return resp, nil
}

// handlePing responds to ping requests
// For WINBINDD_NULL (cmd=0), the protocol version is returned in the first 4 bytes of Data
func (h *Handler) handlePing(_ *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	version := h.protocolVersion
	if version == 0 {
		version = int(protocol.DefaultProtocolVersion)
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}

	// Protocol version goes in first 4 bytes of Data array
	binary.LittleEndian.PutUint32(resp.Data[0:4], uint32(version))

	return resp, nil
}

// handleInfo returns server information
func (h *Handler) handleInfo(_ *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}

	// winbindd_info: separator byte + version fstring (256 bytes).
	resp.Data[0] = byte('\\')
	protocol.SetString(resp.Data[1:1+protocol.WinbindFixedStringLen], adbindInfoVersionString())

	return resp, nil
}

func adbindInfoVersionString() string {
	version := "dev"
	if info, ok := debug.ReadBuildInfo(); ok {
		v := strings.TrimSpace(info.Main.Version)
		if v != "" && v != "(devel)" {
			version = v
		}
	}
	return "adbind-" + version
}

// handleDomainName returns the NetBIOS domain name fetched from AD
func (h *Handler) handleDomainName(_ *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}

	netbiosName := ""
	if h.config != nil {
		netbiosName = strings.TrimSpace(h.config.Domain.NetbiosName)
	}
	if name, err := h.getNetbiosName(); err == nil && name != "" {
		netbiosName = name
	} else if h.queries != nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, err
	}
	if netbiosName == "" {
		nameAuto := false
		if h.config != nil {
			nameAuto = h.config.Domain.NameAuto
		}
		// Only use legacy fallback when domain name was explicitly configured,
		// not when it was auto-derived from DNS first label.
		if !nameAuto {
			netbiosName = strings.TrimSpace(h.domain)
		}
	}
	if netbiosName == "" {
		resp.Result = protocol.WinbindResultError
		return resp, errors.New("netbios domain name unavailable")
	}

	protocol.SetString(resp.Data[:], netbiosName)
	h.logger.Infof("Domain name requested: %s", netbiosName)

	return resp, nil
}

// handleNetbiosName returns the NetBIOS name (machine/computer name)
func (h *Handler) handleNetbiosName(_ *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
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
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}

	netbiosName := h.domain
	dnsDomainUpper := strings.ToUpper(h.dnsDomain)
	domainSID := ""
	switch {
	case h.queries != nil:
		selector := protocol.ExtractString(req.Domain[:])
		if len(req.CommandData) >= 256 {
			selector = protocol.ExtractString(req.CommandData[:256])
		}
		metadata, err := h.queries.DomainInfo(h.readContext(), selector)
		if err != nil {
			return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, fmt.Errorf("read domain info for winbind response: %w", err)
		}
		netbiosName, dnsDomainUpper, domainSID = metadata.NetbiosName, strings.ToUpper(metadata.DNSName), metadata.SID
	case h.domainObj != nil:
		summary := h.domainObj.ResolveWinbindDomainSummary(h.domain)
		if summary.NetbiosName != "" {
			netbiosName = summary.NetbiosName
		}
		if summary.DNSDomain != "" {
			dnsDomainUpper = summary.DNSDomain
		}
		domainSID = summary.DomainSID
	default:
		if sid, err := h.getDomainSID(); err == nil {
			domainSID = sid
		}
	}

	info := protocol.WinbinddDomainInfo{}
	protocol.SetString(info.Name[:], netbiosName)
	protocol.SetString(info.AltName[:], dnsDomainUpper)
	protocol.SetString(info.SID[:], domainSID)
	info.NativeMode = 1
	info.ActiveDirectory = 1
	info.Primary = 1

	buf := new(bytes.Buffer)
	if err := binary.Write(buf, binary.LittleEndian, info); err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, fmt.Errorf("encode winbind domain info: %w", err)
	}
	copy(resp.Data[:], buf.Bytes())
	h.logger.Infof("Domain info requested: %s (%s)", netbiosName, h.dnsDomain)

	return resp, nil
}

// handleGetDCName returns a domain controller's name and IP address for a domain
// This command returns the name and address of one accessible DC for the given domain.
func (h *Handler) handleGetDCName(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}

	// Extract the domain name from the request and let Domain resolve the canonical DC list.
	domainRequested := protocol.ExtractString(req.Domain[:])
	if h.domainObj == nil {
		h.logger.Infof("No domain object available for domain lookup: %s", domainRequested)
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, nil
	}
	dcs := h.domainObj.GetDCs(domainRequested, h.config.Domain.NetbiosName)
	if len(dcs) == 0 {
		h.logger.Infof("No cached DC information available for domain: %s", domainRequested)
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, nil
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
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, fmt.Errorf("encode winbind controller info: %w", err)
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

	h.logger.Infof("GetDCName requested for domain: %s, returning DC: %s (%s)", domainRequested, dcName, dcIP)

	return resp, nil
}

func (h *Handler) handleGetDCNameCmd36Compat(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	domainRequested := extractGetDCNameTargetDomain(req)
	if domainRequested == "" {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, nil
	}
	if h.domainObj == nil {
		h.logger.Infof("No domain object available for cmd36 getdcname compatibility lookup: %s", domainRequested)
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, nil
	}

	dcs := h.domainObj.GetDCs(domainRequested, h.config.Domain.NetbiosName)
	if len(dcs) == 0 {
		h.logger.Infof("No cached DC information available for cmd36 getdcname compatibility lookup: %s", domainRequested)
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, nil
	}

	dcName := strings.TrimSpace(dcs[0].Name)
	if dcName == "" {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, nil
	}

	resp := &protocol.WinbinddResponse{Result: protocol.WinbindResultOK, StructVersion: protocol.WinbindResponseStructVersion}
	protocol.SetString(resp.Data[:protocol.WinbindFixedStringLen], dcName)

	h.logger.Infof("GetDCName(cmd36 compat) requested for domain: %s, returning DC: %s", domainRequested, dcName)
	return resp, nil
}

// handleDsGetDCName handles WINBINDD_DSGETDCNAME requests, returning comprehensive domain controller information
// including GUID, forest name, sites, and client site using cached metadata
func (h *Handler) handleDsGetDCName(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}

	// Extract the domain name from the request Data field
	// DSGETDCNAME passes domain_name in data.dsgetdcname.domain_name (offset 0 in Data field)
	domainRequested := protocol.ExtractString(req.Data[0:256])
	if domainRequested == "" {
		// Fall back to request-level domain if available
		domainRequested = protocol.ExtractString(req.Domain[:])
	}
	if h.domainObj == nil {
		h.logger.Infof("DsGetDCName: no domain object available for domain lookup")
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, nil
	}

	resolved, err := h.domainObj.ResolveDsGetDCName(domainRequested, h.config.Domain.NetbiosName)
	if err != nil {
		h.logger.Infof("DsGetDCName: %v", err)
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, nil
	}

	domainRequested = resolved.RequestedDomain
	info := resolved.Info
	dcName := resolved.DC.Name
	dcIP := resolved.DC.IP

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
	if !netutil.IsValidIP(dcIP) {
		addrType = 2 // NETBIOS
	}
	buf.Write(binary.LittleEndian.AppendUint32(nil, addrType))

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
	buf.Write(binary.LittleEndian.AppendUint32(nil, dcFlags))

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

	h.logger.Infof("DsGetDCName requested for domain: %s, returning: dc_unc=%s, guid=%s, forest=%s, client_site=%s",
		domainRequested, dcUNC, info.GUID, info.Forest, info.ClientSite)

	return resp, nil
}

// handleListTrustDom returns a list of trusted domains in the proper order:
// 1. BUILTIN
// 2. Local machine NetBIOS domain
// 3. Domain we're joined to (configured domain)
// 4. Online trusted/routed domains
// 5. Offline trusted/routed domains
func (h *Handler) handleListTrustDom(_ *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	h.logger.Infof("Listing trusted domains")
	if h.domainObj == nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, errors.New("domain object is required")
	}

	entries := h.domainObj.ListTrustedDomainsForWinbind(h.config.Domain.NetbiosName, h.config.Domain.LocalSID)
	count, err := wireCount(len(entries))
	if err != nil {
		return nil, err
	}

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
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
		ExtraData:     []byte(domainList.String()),
	}

	// Encode TrustdomCnt as first 4 bytes of Data (little-endian uint32)
	// This matches the protocol: Data[0:4] contains count, remaining Data is padding
	// The trust domain entries are encoded in ExtraData as newline-separated, backslash-delimited strings
	binary.LittleEndian.PutUint32(resp.Data[0:4], count)

	h.logger.Infof("Listed %d trusted domains", len(entries))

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
