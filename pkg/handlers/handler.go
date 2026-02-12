// Package handlers implements request handling for winbindd protocol commands.
// It translates winbindd requests into LDAP queries and formats responses.
package handlers

import (
	"fmt"
	"log"
	"strings"

	"github.com/quark/adbind/pkg/ldapclient"
	"github.com/quark/adbind/pkg/protocol"
)

// Handler implements the RequestHandler interface and processes winbindd commands.
// It connects to Active Directory via LDAP to fulfill requests.
type Handler struct {
	adClient        *ldapclient.ADClient
	domain          string
	dnsDomain       string
	protocolVersion int
}

// NewHandler creates a new request handler with an Active Directory client.
// The domain and dnsDomain parameters specify the NetBIOS and DNS domain names.
// The protocolVersion specifies which winbind protocol version to use (32-33).
func NewHandler(adClient *ldapclient.ADClient, domain, dnsDomain string, protocolVersion int) *Handler {
	return &Handler{
		adClient:        adClient,
		domain:          domain,
		dnsDomain:       dnsDomain,
		protocolVersion: protocolVersion,
	}
}

// HandleRequest processes a winbindd request and returns a response.
// It routes the request to the appropriate handler based on the command code.
func (h *Handler) HandleRequest(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result: protocol.WINBINDD_OK,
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

	default:
		log.Printf("Unhandled command: %d", req.Cmd)
		resp.Result = protocol.WINBINDD_ERROR
		return resp, fmt.Errorf("unhandled command: %d", req.Cmd)
	}
}

// handleInterfaceVersion returns the winbind interface version
func (h *Handler) handleInterfaceVersion(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result: protocol.WINBINDD_OK,
	}

	// Return interface version in data field
	version := h.protocolVersion
	if version == 0 {
		version = protocol.WINBINDD_INTERFACE_VERSION
	}
	protocol.SetString(resp.Data[:], fmt.Sprintf("%d", version))

	log.Printf("Interface version requested: %d", version)
	return resp, nil
}

// handlePing responds to ping requests
// For WINBINDD_NULL (cmd=0), the result field contains the protocol version
func (h *Handler) handlePing(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	version := h.protocolVersion
	if version == 0 {
		version = protocol.WINBINDD_INTERFACE_VERSION
	}
	return &protocol.WinbinddResponse{
		Result: uint32(version),
	}, nil
}

// handleInfo returns server information
func (h *Handler) handleInfo(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result: protocol.WINBINDD_OK,
	}

	info := fmt.Sprintf("adbind - Active Directory authentication service")
	protocol.SetString(resp.Data[:], info)

	return resp, nil
}

// handleDomainName returns the domain name
func (h *Handler) handleDomainName(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result: protocol.WINBINDD_OK,
	}

	protocol.SetString(resp.Data[:], h.domain)
	log.Printf("Domain name requested: %s", h.domain)

	return resp, nil
}

// handleNetbiosName returns the NetBIOS name
func (h *Handler) handleNetbiosName(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	resp := &protocol.WinbinddResponse{
		Result: protocol.WINBINDD_OK,
	}

	protocol.SetString(resp.Data[:], h.domain)

	return resp, nil
}

// handleGetPwNam looks up user by name
func (h *Handler) handleGetPwNam(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	username := protocol.ExtractString(req.User[:])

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
			Result: protocol.WINBINDD_ERROR,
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
		Result: protocol.WINBINDD_OK,
	}

	// Compact data layout: name(0-255), passwd(256-511), uid(512-515), gid(516-519), gecos(520-639), dir(640-767), shell(768-895)
	copy(resp.Data[:256], passwd.PWName[:])
	copy(resp.Data[256:512], passwd.PWPasswd[:])
	// Pack UID and GID
	resp.Data[512] = byte(passwd.PWUID)
	resp.Data[513] = byte(passwd.PWUID >> 8)
	resp.Data[514] = byte(passwd.PWUID >> 16)
	resp.Data[515] = byte(passwd.PWUID >> 24)
	resp.Data[516] = byte(passwd.PWGID)
	resp.Data[517] = byte(passwd.PWGID >> 8)
	resp.Data[518] = byte(passwd.PWGID >> 16)
	resp.Data[519] = byte(passwd.PWGID >> 24)
	// Use smaller fields for the rest
	copy(resp.Data[520:640], passwd.PWGecos[:120])
	copy(resp.Data[640:768], passwd.PWDir[:128])
	copy(resp.Data[768:896], passwd.PWShell[:128])

	log.Printf("User found: %s (UID: %d, GID: %d)", userInfo.Username, userInfo.UID, userInfo.GID)

	return resp, nil
}

// handleGetPwUid looks up user information by POSIX UID.
// It queries Active Directory and returns passwd structure data.
func (h *Handler) handleGetPwUid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	uid := req.UID

	log.Printf("Looking up user by UID: %d", uid)

	userInfo, err := h.adClient.GetUserByUID(uid)
	if err != nil {
		log.Printf("User lookup by UID failed for %d: %v", uid, err)
		return &protocol.WinbinddResponse{
			Result: protocol.WINBINDD_ERROR,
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
		Result: protocol.WINBINDD_OK,
	}

	// Compact data layout
	copy(resp.Data[:256], passwd.PWName[:])
	copy(resp.Data[256:512], passwd.PWPasswd[:])
	resp.Data[512] = byte(passwd.PWUID)
	resp.Data[513] = byte(passwd.PWUID >> 8)
	resp.Data[514] = byte(passwd.PWUID >> 16)
	resp.Data[515] = byte(passwd.PWUID >> 24)
	resp.Data[516] = byte(passwd.PWGID)
	resp.Data[517] = byte(passwd.PWGID >> 8)
	resp.Data[518] = byte(passwd.PWGID >> 16)
	resp.Data[519] = byte(passwd.PWGID >> 24)
	copy(resp.Data[520:640], passwd.PWGecos[:120])
	copy(resp.Data[640:768], passwd.PWDir[:128])
	copy(resp.Data[768:896], passwd.PWShell[:128])

	log.Printf("User found by UID: %s (UID: %d)", userInfo.Username, uid)

	return resp, nil
}

// handleGetGrNam looks up group information by group name.
// It queries Active Directory and returns group structure data.
func (h *Handler) handleGetGrNam(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	groupname := protocol.ExtractString(req.Group[:])

	// Strip domain prefix if present
	if idx := strings.Index(groupname, "\\"); idx != -1 {
		groupname = groupname[idx+1:]
	}

	log.Printf("Looking up group: %s", groupname)

	groupInfo, err := h.adClient.GetGroupByName(groupname)
	if err != nil {
		log.Printf("Group lookup failed for %s: %v", groupname, err)
		return &protocol.WinbinddResponse{
			Result: protocol.WINBINDD_ERROR,
		}, err
	}

	group := protocol.Wingroup{
		GRGID:    groupInfo.GID,
		NumGrMem: uint32(len(groupInfo.Members)),
	}

	protocol.SetString(group.GRName[:], groupInfo.Name)
	protocol.SetString(group.GRPasswd[:], "x")

	resp := &protocol.WinbinddResponse{
		Result: protocol.WINBINDD_OK,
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
	gid := req.GID

	log.Printf("Looking up group by GID: %d", gid)

	groupInfo, err := h.adClient.GetGroupByGID(gid)
	if err != nil {
		log.Printf("Group lookup by GID failed for %d: %v", gid, err)
		return &protocol.WinbinddResponse{
			Result: protocol.WINBINDD_ERROR,
		}, err
	}

	group := protocol.Wingroup{
		GRGID:    groupInfo.GID,
		NumGrMem: uint32(len(groupInfo.Members)),
	}

	protocol.SetString(group.GRName[:], groupInfo.Name)
	protocol.SetString(group.GRPasswd[:], "x")

	resp := &protocol.WinbinddResponse{
		Result: protocol.WINBINDD_OK,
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
			Result: protocol.WINBINDD_ERROR,
		}, err
	}

	log.Printf("Authentication successful for user: %s", username)

	return &protocol.WinbinddResponse{
		Result: protocol.WINBINDD_OK,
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
			Result: protocol.WINBINDD_ERROR,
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
		Result:    protocol.WINBINDD_OK,
		ExtraData: []byte(userList.String()),
	}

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
			Result: protocol.WINBINDD_ERROR,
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
		Result:    protocol.WINBINDD_OK,
		ExtraData: []byte(groupList.String()),
	}

	log.Printf("Listed %d groups", len(groups))

	return resp, nil
}
