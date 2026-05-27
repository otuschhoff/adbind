// Package handlers implements request handling for winbindd protocol commands.
// It translates winbindd requests into LDAP queries and formats responses.
package handlers

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldap"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

// Handler implements the RequestHandler interface and processes winbindd commands.
// It connects to Active Directory via LDAP to fulfill requests.
type Handler struct {
	adClient        *ldapclient.ADClient
	domainObj       *domain.Domain
	ldapClient      ldap.Client // Injected LDAP client (can be nil for backward compatibility)
	domain          string
	dnsDomain       string
	protocolVersion int
	config          *config.Config
}

func (h *Handler) SetDomainObject(d *domain.Domain) {
	h.domainObj = d
}

type dcInfo struct {
	Name string // Hostname of the DC
	IP   string // IP address of the DC
}

type domainInfo = domain.DomainInfo

type handlerBackend interface {
	GetNetbiosName() (string, error)
	GetDomainSID() (string, error)
	GetUserByName(username string) (*ldapclient.UserInfo, error)
	GetUserByUID(uid uint32) (*ldapclient.UserInfo, error)
	GetGroupByName(groupname string) (*ldapclient.GroupInfo, error)
	GetGroupByGID(gid uint32) (*ldapclient.GroupInfo, error)
	AuthenticateUser(username, password string) error
	ListUsers() ([]*ldapclient.UserInfo, error)
	ListGroups() ([]*ldapclient.GroupInfo, error)
	GetUserGroups(username string) ([]uint32, error)
	GetUserBySID(sid string) (*ldapclient.UserInfo, error)
	GetComputerSID(hostname string) (string, error)
	LookupSID(sid string) (name string, accountType int, err error)
	LookupName(name string) (sid string, accountType int, err error)
	SIDToUID(sid string) (uint32, error)
	SIDToGID(sid string) (uint32, error)
	UIDToSID(uid uint32) (string, error)
	GIDToSID(gid uint32) (string, error)
}

type domainBackend struct {
	domainObj *domain.Domain
}

func (b domainBackend) GetNetbiosName() (string, error) { return b.domainObj.GetNetbiosName() }
func (b domainBackend) GetDomainSID() (string, error)   { return b.domainObj.GetDomainSID() }
func (b domainBackend) GetUserByName(username string) (*ldapclient.UserInfo, error) {
	return b.domainObj.GetUser(username)
}
func (b domainBackend) GetUserByUID(uid uint32) (*ldapclient.UserInfo, error) {
	return b.domainObj.GetUserByUID(uid)
}
func (b domainBackend) GetGroupByName(groupname string) (*ldapclient.GroupInfo, error) {
	return b.domainObj.GetGroup(groupname)
}
func (b domainBackend) GetGroupByGID(gid uint32) (*ldapclient.GroupInfo, error) {
	return b.domainObj.GetGroupByGID(gid)
}
func (b domainBackend) AuthenticateUser(username, password string) error {
	return fmt.Errorf("domain backend does not support direct authentication")
}
func (b domainBackend) ListUsers() ([]*ldapclient.UserInfo, error) { return b.domainObj.ListUsers() }
func (b domainBackend) ListGroups() ([]*ldapclient.GroupInfo, error) {
	return b.domainObj.ListGroups()
}
func (b domainBackend) GetUserGroups(username string) ([]uint32, error) { return b.domainObj.GetUserGroups(username) }
func (b domainBackend) GetUserBySID(sid string) (*ldapclient.UserInfo, error) {
	return b.domainObj.GetUserBySID(sid)
}
func (b domainBackend) GetComputerSID(hostname string) (string, error) { return b.domainObj.GetComputerSID(hostname) }
func (b domainBackend) LookupSID(sid string) (name string, accountType int, err error) {
	return b.domainObj.LookupSID(sid)
}
func (b domainBackend) LookupName(name string) (sid string, accountType int, err error) {
	return b.domainObj.LookupName(name)
}
func (b domainBackend) SIDToUID(sid string) (uint32, error) { return b.domainObj.SIDToUID(sid) }
func (b domainBackend) SIDToGID(sid string) (uint32, error) { return b.domainObj.SIDToGID(sid) }
func (b domainBackend) UIDToSID(uid uint32) (string, error) { return b.domainObj.UIDToSID(uid) }
func (b domainBackend) GIDToSID(gid uint32) (string, error) { return b.domainObj.GIDToSID(gid) }

type adBackend struct {
	adClient *ldapclient.ADClient
}

func (b adBackend) GetNetbiosName() (string, error) { return b.adClient.GetNetbiosName() }
func (b adBackend) GetDomainSID() (string, error)   { return b.adClient.GetDomainSID() }
func (b adBackend) GetUserByName(username string) (*ldapclient.UserInfo, error) {
	return b.adClient.GetUserByName(username)
}
func (b adBackend) GetUserByUID(uid uint32) (*ldapclient.UserInfo, error) { return b.adClient.GetUserByUID(uid) }
func (b adBackend) GetGroupByName(groupname string) (*ldapclient.GroupInfo, error) {
	return b.adClient.GetGroupByName(groupname)
}
func (b adBackend) GetGroupByGID(gid uint32) (*ldapclient.GroupInfo, error) { return b.adClient.GetGroupByGID(gid) }
func (b adBackend) AuthenticateUser(username, password string) error {
	return b.adClient.AuthenticateUser(username, password)
}
func (b adBackend) ListUsers() ([]*ldapclient.UserInfo, error) { return b.adClient.ListUsers() }
func (b adBackend) ListGroups() ([]*ldapclient.GroupInfo, error) { return b.adClient.ListGroups() }
func (b adBackend) GetUserGroups(username string) ([]uint32, error) {
	return b.adClient.GetUserGroups(username)
}
func (b adBackend) GetUserBySID(sid string) (*ldapclient.UserInfo, error) { return b.adClient.GetUserBySID(sid) }
func (b adBackend) GetComputerSID(hostname string) (string, error) { return b.adClient.GetComputerSID(hostname) }
func (b adBackend) LookupSID(sid string) (name string, accountType int, err error) { return b.adClient.LookupSID(sid) }
func (b adBackend) LookupName(name string) (sid string, accountType int, err error) {
	return b.adClient.LookupName(name)
}
func (b adBackend) SIDToUID(sid string) (uint32, error) { return b.adClient.SIDToUID(sid) }
func (b adBackend) SIDToGID(sid string) (uint32, error) { return b.adClient.SIDToGID(sid) }
func (b adBackend) UIDToSID(uid uint32) (string, error) { return b.adClient.UIDToSID(uid) }
func (b adBackend) GIDToSID(gid uint32) (string, error) { return b.adClient.GIDToSID(gid) }

type ldapBackend struct {
	ldapClient ldap.Client
}

func (b ldapBackend) GetNetbiosName() (string, error) { return b.ldapClient.GetNetbiosName() }
func (b ldapBackend) GetDomainSID() (string, error)   { return b.ldapClient.GetDomainSID() }
func (b ldapBackend) GetUserByName(username string) (*ldapclient.UserInfo, error) {
	userInfo, err := b.ldapClient.GetUserByName(username)
	if err != nil {
		return nil, err
	}
	return userFromLDAP(userInfo), nil
}
func (b ldapBackend) GetUserByUID(uid uint32) (*ldapclient.UserInfo, error) {
	userInfo, err := b.ldapClient.GetUserByUID(uid)
	if err != nil {
		return nil, err
	}
	return userFromLDAP(userInfo), nil
}
func (b ldapBackend) GetGroupByName(groupname string) (*ldapclient.GroupInfo, error) {
	groupInfo, err := b.ldapClient.GetGroupByName(groupname)
	if err != nil {
		return nil, err
	}
	return groupFromLDAP(groupInfo), nil
}
func (b ldapBackend) GetGroupByGID(gid uint32) (*ldapclient.GroupInfo, error) {
	groupInfo, err := b.ldapClient.GetGroupByGID(gid)
	if err != nil {
		return nil, err
	}
	return groupFromLDAP(groupInfo), nil
}
func (b ldapBackend) AuthenticateUser(username, password string) error {
	return b.ldapClient.Authenticate(username, password)
}
func (b ldapBackend) ListUsers() ([]*ldapclient.UserInfo, error) {
	return nil, fmt.Errorf("no domain object or AD client initialized")
}
func (b ldapBackend) ListGroups() ([]*ldapclient.GroupInfo, error) {
	return nil, fmt.Errorf("no domain object or AD client initialized")
}
func (b ldapBackend) GetUserGroups(username string) ([]uint32, error) {
	return nil, fmt.Errorf("no domain object or AD client initialized")
}
func (b ldapBackend) GetUserBySID(sid string) (*ldapclient.UserInfo, error) {
	return nil, fmt.Errorf("no domain object or AD client initialized")
}
func (b ldapBackend) GetComputerSID(hostname string) (string, error) { return b.ldapClient.GetComputerSID(hostname) }
func (b ldapBackend) LookupSID(sid string) (name string, accountType int, err error) {
	return "", 0, fmt.Errorf("no domain object or AD client initialized")
}
func (b ldapBackend) LookupName(name string) (sid string, accountType int, err error) {
	return "", 0, fmt.Errorf("no domain object or AD client initialized")
}
func (b ldapBackend) SIDToUID(sid string) (uint32, error) {
	return 0, fmt.Errorf("no domain object or AD client initialized")
}
func (b ldapBackend) SIDToGID(sid string) (uint32, error) {
	return 0, fmt.Errorf("no domain object or AD client initialized")
}
func (b ldapBackend) UIDToSID(uid uint32) (string, error) {
	return "", fmt.Errorf("no domain object or AD client initialized")
}
func (b ldapBackend) GIDToSID(gid uint32) (string, error) {
	return "", fmt.Errorf("no domain object or AD client initialized")
}

func userFromLDAP(userInfo *ldap.UserInfo) *ldapclient.UserInfo {
	if userInfo == nil {
		return nil
	}
	return &ldapclient.UserInfo{
		Username:      userInfo.Username,
		UID:           userInfo.UID,
		GID:           userInfo.GID,
		Gecos:         userInfo.Gecos,
		HomeDirectory: userInfo.HomeDirectory,
		Shell:         userInfo.Shell,
		SID:           userInfo.SID,
		DN:            userInfo.DN,
	}
}

func groupFromLDAP(groupInfo *ldap.GroupInfo) *ldapclient.GroupInfo {
	if groupInfo == nil {
		return nil
	}
	return &ldapclient.GroupInfo{
		Name:    groupInfo.Name,
		GID:     groupInfo.GID,
		SID:     groupInfo.SID,
		Members: groupInfo.Members,
		DN:      groupInfo.DN,
	}
}

func (h *Handler) backend() (handlerBackend, error) {
	if h.domainObj != nil {
		return domainBackend{domainObj: h.domainObj}, nil
	}
	if h.adClient != nil {
		return adBackend{adClient: h.adClient}, nil
	}
	if h.ldapClient != nil {
		return ldapBackend{ldapClient: h.ldapClient}, nil
	}
	return nil, fmt.Errorf("no backend initialized")
}

// Helper methods route through a single backend selector.

func (h *Handler) getNetbiosName() (string, error) {
	b, err := h.backend()
	if err != nil {
		return "", fmt.Errorf("neither ADClient nor ldapClient initialized")
	}
	return b.GetNetbiosName()
}

func (h *Handler) getDomainSID() (string, error) {
	b, err := h.backend()
	if err != nil {
		return "", fmt.Errorf("neither ADClient nor ldapClient initialized")
	}
	return b.GetDomainSID()
}

func (h *Handler) getUserByName(username string) (*ldapclient.UserInfo, error) {
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("neither ADClient nor ldapClient initialized")
	}
	return b.GetUserByName(username)
}

func (h *Handler) getUserByUID(uid uint32) (*ldapclient.UserInfo, error) {
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("neither ADClient nor ldapClient initialized")
	}
	return b.GetUserByUID(uid)
}

func (h *Handler) getGroupByName(groupname string) (*ldapclient.GroupInfo, error) {
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("neither ADClient nor ldapClient initialized")
	}
	return b.GetGroupByName(groupname)
}

func (h *Handler) getGroupByGID(gid uint32) (*ldapclient.GroupInfo, error) {
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("neither ADClient nor ldapClient initialized")
	}
	return b.GetGroupByGID(gid)
}

func (h *Handler) authenticateUser(username, password string) error {
	if h.adClient != nil {
		return h.adClient.AuthenticateUser(username, password)
	}
	if h.ldapClient != nil {
		return h.ldapClient.Authenticate(username, password)
	}
	return fmt.Errorf("neither ADClient nor ldapClient initialized")
}

func (h *Handler) listUsers() ([]*ldapclient.UserInfo, error) {
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("no domain object or AD client initialized")
	}
	return b.ListUsers()
}

func (h *Handler) listGroups() ([]*ldapclient.GroupInfo, error) {
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("no domain object or AD client initialized")
	}
	return b.ListGroups()
}

func (h *Handler) getUserGroups(username string) ([]uint32, error) {
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("no domain object or AD client initialized")
	}
	return b.GetUserGroups(username)
}

func (h *Handler) getUserBySID(sid string) (*ldapclient.UserInfo, error) {
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("no domain object or AD client initialized")
	}
	return b.GetUserBySID(sid)
}

func (h *Handler) getComputerSID(hostname string) (string, error) {
	b, err := h.backend()
	if err != nil {
		return "", fmt.Errorf("no domain object or AD client initialized")
	}
	return b.GetComputerSID(hostname)
}

func (h *Handler) lookupSID(sid string) (name string, accountType int, err error) {
	b, err := h.backend()
	if err != nil {
		return "", 0, fmt.Errorf("no domain object or AD client initialized")
	}
	return b.LookupSID(sid)
}

func (h *Handler) lookupName(name string) (sid string, accountType int, err error) {
	b, err := h.backend()
	if err != nil {
		return "", 0, fmt.Errorf("no domain object or AD client initialized")
	}
	return b.LookupName(name)
}

func (h *Handler) sidToUID(sid string) (uint32, error) {
	b, err := h.backend()
	if err != nil {
		return 0, fmt.Errorf("no domain object or AD client initialized")
	}
	return b.SIDToUID(sid)
}

func (h *Handler) sidToGID(sid string) (uint32, error) {
	b, err := h.backend()
	if err != nil {
		return 0, fmt.Errorf("no domain object or AD client initialized")
	}
	return b.SIDToGID(sid)
}

func (h *Handler) uidToSID(uid uint32) (string, error) {
	b, err := h.backend()
	if err != nil {
		return "", fmt.Errorf("no domain object or AD client initialized")
	}
	return b.UIDToSID(uid)
}

func (h *Handler) gidToSID(gid uint32) (string, error) {
	b, err := h.backend()
	if err != nil {
		return "", fmt.Errorf("no domain object or AD client initialized")
	}
	return b.GIDToSID(gid)
}

// NewHandler creates a new Handler with an ADClient.
func NewHandler(adClient *ldapclient.ADClient, domain, dnsDomain string, protocolVersion int, cfg *config.Config) *Handler {
	h := &Handler{
		adClient:        adClient,
		domain:          domain,
		dnsDomain:       dnsDomain,
		protocolVersion: protocolVersion,
		config:          cfg,
	}
	return h
}

// NewHandlerWithLDAP creates a new Handler with an injected LDAP client.
func NewHandlerWithLDAP(adClient *ldapclient.ADClient, ldapClient ldap.Client, domain, dnsDomain string, protocolVersion int, cfg *config.Config) *Handler {
	h := NewHandler(adClient, domain, dnsDomain, protocolVersion, cfg)
	h.ldapClient = ldapClient
	return h
}
