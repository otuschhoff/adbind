// Package handlers implements request handling for winbindd protocol commands.
// It translates winbindd requests into LDAP queries and formats responses.
package handlers

import (
	"fmt"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldap"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

// Handler implements the RequestHandler interface and processes winbindd commands.
// It connects to Active Directory via LDAP to fulfill requests.
type Handler struct {
	adClient            *ldapclient.ADClient
	domainObj           *domain.Domain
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
	trustedWarmups      sync.Map                       // Tracks trusted-domain warmups already started
	backgroundOnce      sync.Once                      // Ensures background scanners start once
	dcCacheMu           sync.RWMutex                   // Protects dcCache
	dcCache             map[string][]dcInfo            // Cached DCs keyed by DNS domain
	dcCacheLastScan     time.Time                      // Time of last DC cache refresh
	dcLookupStopChan    chan struct{}                  // Channel to signal DC lookup scanner to stop
	domainInfoCacheMu   sync.RWMutex                   // Protects domainInfoCache
	domainInfoCache     map[string]*domainInfo         // Cached domain metadata keyed by DNS domain
	domainInfoStopChan  chan struct{}                  // Channel to signal domain info scanner to stop
}

func (h *Handler) SetDomainObject(d *domain.Domain) {
	h.domainObj = d
}

type dcInfo struct {
	Name string // Hostname of the DC
	IP   string // IP address of the DC
}

type domainInfo struct {
	GUID          string    // Domain GUID
	GUIDFetched   bool      // Whether GUID has been fetched
	Forest        string    // Forest name
	ForestFetched bool      // Whether forest name has been fetched
	Sites         []string  // List of AD sites
	ClientSite    string    // Client's AD site
	SitesLastScan time.Time // When sites were last scanned
}

// Helper methods for ADClient calls (with fallback to ldapClient)

func (h *Handler) getNetbiosName() (string, error) {
	if h.domainObj != nil {
		return h.domainObj.GetNetbiosName()
	}
	if h.adClient != nil {
		return h.adClient.GetNetbiosName()
	}
	if h.ldapClient != nil {
		return h.ldapClient.GetNetbiosName()
	}
	return "", fmt.Errorf("neither ADClient nor ldapClient initialized")
}

func (h *Handler) getDomainSID() (string, error) {
	if h.domainObj != nil {
		return h.domainObj.GetDomainSID()
	}
	if h.adClient != nil {
		return h.adClient.GetDomainSID()
	}
	if h.ldapClient != nil {
		return h.ldapClient.GetDomainSID()
	}
	return "", fmt.Errorf("neither ADClient nor ldapClient initialized")
}

func (h *Handler) getUserByName(username string) (*ldapclient.UserInfo, error) {
	if h.domainObj != nil {
		return h.domainObj.GetUser(username)
	}
	if h.adClient != nil {
		return h.adClient.GetUserByName(username)
	}
	if h.ldapClient != nil {
		userInfo, err := h.ldapClient.GetUserByName(username)
		if err != nil {
			return nil, err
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
		}, nil
	}
	return nil, fmt.Errorf("neither ADClient nor ldapClient initialized")
}

func (h *Handler) getUserByUID(uid uint32) (*ldapclient.UserInfo, error) {
	if h.domainObj != nil {
		return h.domainObj.GetUserByUID(uid)
	}
	if h.adClient != nil {
		return h.adClient.GetUserByUID(uid)
	}
	if h.ldapClient != nil {
		userInfo, err := h.ldapClient.GetUserByUID(uid)
		if err != nil {
			return nil, err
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
		}, nil
	}
	return nil, fmt.Errorf("neither ADClient nor ldapClient initialized")
}

func (h *Handler) getGroupByName(groupname string) (*ldapclient.GroupInfo, error) {
	if h.domainObj != nil {
		return h.domainObj.GetGroup(groupname)
	}
	if h.adClient != nil {
		return h.adClient.GetGroupByName(groupname)
	}
	if h.ldapClient != nil {
		groupInfo, err := h.ldapClient.GetGroupByName(groupname)
		if err != nil {
			return nil, err
		}
		return &ldapclient.GroupInfo{
			Name:    groupInfo.Name,
			GID:     groupInfo.GID,
			SID:     groupInfo.SID,
			Members: groupInfo.Members,
			DN:      groupInfo.DN,
		}, nil
	}
	return nil, fmt.Errorf("neither ADClient nor ldapClient initialized")
}

func (h *Handler) getGroupByGID(gid uint32) (*ldapclient.GroupInfo, error) {
	if h.domainObj != nil {
		return h.domainObj.GetGroupByGID(gid)
	}
	if h.adClient != nil {
		return h.adClient.GetGroupByGID(gid)
	}
	if h.ldapClient != nil {
		groupInfo, err := h.ldapClient.GetGroupByGID(gid)
		if err != nil {
			return nil, err
		}
		return &ldapclient.GroupInfo{
			Name:    groupInfo.Name,
			GID:     groupInfo.GID,
			SID:     groupInfo.SID,
			Members: groupInfo.Members,
			DN:      groupInfo.DN,
		}, nil
	}
	return nil, fmt.Errorf("neither ADClient nor ldapClient initialized")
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
	if h.domainObj != nil {
		return h.domainObj.ListUsers()
	}
	if h.adClient != nil {
		return h.adClient.ListUsers()
	}
	return nil, fmt.Errorf("no domain object or AD client initialized")
}

func (h *Handler) listGroups() ([]*ldapclient.GroupInfo, error) {
	if h.domainObj != nil {
		return h.domainObj.ListGroups()
	}
	if h.adClient != nil {
		return h.adClient.ListGroups()
	}
	return nil, fmt.Errorf("no domain object or AD client initialized")
}

func (h *Handler) getUserGroups(username string) ([]uint32, error) {
	if h.domainObj != nil {
		return h.domainObj.GetUserGroups(username)
	}
	if h.adClient != nil {
		return h.adClient.GetUserGroups(username)
	}
	return nil, fmt.Errorf("no domain object or AD client initialized")
}

func (h *Handler) getUserBySID(sid string) (*ldapclient.UserInfo, error) {
	if h.domainObj != nil {
		return h.domainObj.GetUserBySID(sid)
	}
	if h.adClient != nil {
		return h.adClient.GetUserBySID(sid)
	}
	return nil, fmt.Errorf("no domain object or AD client initialized")
}

func (h *Handler) getComputerSID(hostname string) (string, error) {
	if h.domainObj != nil {
		return h.domainObj.GetComputerSID(hostname)
	}
	if h.adClient != nil {
		return h.adClient.GetComputerSID(hostname)
	}
	return "", fmt.Errorf("no domain object or AD client initialized")
}

func (h *Handler) lookupSID(sid string) (name string, accountType int, err error) {
	if h.domainObj != nil {
		return h.domainObj.LookupSID(sid)
	}
	if h.adClient != nil {
		return h.adClient.LookupSID(sid)
	}
	return "", 0, fmt.Errorf("no domain object or AD client initialized")
}

func (h *Handler) lookupName(name string) (sid string, accountType int, err error) {
	if h.domainObj != nil {
		return h.domainObj.LookupName(name)
	}
	if h.adClient != nil {
		return h.adClient.LookupName(name)
	}
	return "", 0, fmt.Errorf("no domain object or AD client initialized")
}

func (h *Handler) sidToUID(sid string) (uint32, error) {
	if h.domainObj != nil {
		return h.domainObj.SIDToUID(sid)
	}
	if h.adClient != nil {
		return h.adClient.SIDToUID(sid)
	}
	return 0, fmt.Errorf("no domain object or AD client initialized")
}

func (h *Handler) sidToGID(sid string) (uint32, error) {
	if h.domainObj != nil {
		return h.domainObj.SIDToGID(sid)
	}
	if h.adClient != nil {
		return h.adClient.SIDToGID(sid)
	}
	return 0, fmt.Errorf("no domain object or AD client initialized")
}

func (h *Handler) uidToSID(uid uint32) (string, error) {
	if h.domainObj != nil {
		return h.domainObj.UIDToSID(uid)
	}
	if h.adClient != nil {
		return h.adClient.UIDToSID(uid)
	}
	return "", fmt.Errorf("no domain object or AD client initialized")
}

func (h *Handler) gidToSID(gid uint32) (string, error) {
	if h.domainObj != nil {
		return h.domainObj.GIDToSID(gid)
	}
	if h.adClient != nil {
		return h.adClient.GIDToSID(gid)
	}
	return "", fmt.Errorf("no domain object or AD client initialized")
}

// NewHandler creates a new Handler with an ADClient.
func NewHandler(adClient *ldapclient.ADClient, domain, dnsDomain string, protocolVersion int, cfg *config.Config) *Handler {
	h := &Handler{
		adClient:            adClient,
		domain:              domain,
		dnsDomain:           dnsDomain,
		protocolVersion:     protocolVersion,
		config:              cfg,
		dcCache:             make(map[string][]dcInfo),
		domainInfoCache:     make(map[string]*domainInfo),
		trustDomainStopChan: make(chan struct{}),
		dcLookupStopChan:    make(chan struct{}),
		domainInfoStopChan:  make(chan struct{}),
	}
	h.trustDomainScanCond = sync.NewCond(&h.trustDomainScanMu)
	return h
}

// NewHandlerWithLDAP creates a new Handler with an injected LDAP client.
func NewHandlerWithLDAP(adClient *ldapclient.ADClient, ldapClient ldap.Client, domain, dnsDomain string, protocolVersion int, cfg *config.Config) *Handler {
	h := NewHandler(adClient, domain, dnsDomain, protocolVersion, cfg)
	h.ldapClient = ldapClient
	return h
}

// StartBackgroundScanners launches periodic background refresh loops.
func (h *Handler) StartBackgroundScanners() {
	h.backgroundOnce.Do(func() {
		if h.domainObj != nil {
			interval := time.Duration(h.config.Domain.TrustDomainRescanMins) * time.Minute
			h.domainObj.StartTrustDomainScanner(interval)
		} else {
			go h.backgroundTrustDomainScanner()
		}
		go h.backgroundDCLookupScanner()
		go h.backgroundDomainInfoScanner()
	})
}
