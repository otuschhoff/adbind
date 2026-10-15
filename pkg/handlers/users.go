package handlers

import (
	"bytes"
	"encoding/binary"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"strings"
	"time"
)

// handleGetPwNam looks up user by name
func (h *Handler) handleGetPwNam(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	start := time.Now()
	var cacheDur time.Duration
	var ldapDur time.Duration
	var userInfo *ldapclient.UserInfo
	var err error

	username := h.targetNameFromRequest(req)

	// Strip domain prefix if present (DOMAIN\user or user@domain)
	if idx := strings.Index(username, "\\"); h.queries == nil && idx != -1 {
		username = username[idx+1:]
	} else if idx := strings.Index(username, "@"); h.queries == nil && idx != -1 {
		username = username[:idx]
	}

	if h.queries == nil && strings.TrimSpace(username) == "" {
		logging.Infof("GETPWNAM request resolved to empty username; returning not-found response shape")
		return getPasswdNotFoundResponse(), nil
	}

	logging.Infof("Looking up user: %s", username)

	userInfo, cacheDur, ldapDur, err = h.getUserByNameTimed(username)
	h.setCurrentCallDurations(req, cacheDur, ldapDur)
	if err != nil {
		logging.Infof("User lookup failed for %s: %v", username, err)
		if isNotFoundLookupError(err) {
			return getPasswdNotFoundResponse(), nil
		}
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

	logging.Infof("User found: %s (UID: %d, GID: %d)%s", userInfo.Username, userInfo.UID, userInfo.GID, h.durationSuffix(time.Since(start), cacheDur, ldapDur))

	return resp, nil
}

func getPasswdNotFoundResponse() *protocol.WinbinddResponse {
	// Samba traces for GETPWNAM not-found use struct_version=0 with empty passwd payload.
	return &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_ERROR,
		StructVersion: 0,
	}
}

// handleGetPwUid looks up user information by POSIX UID.
// It queries Active Directory and returns passwd structure data.
func (h *Handler) handleGetPwUid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	start := time.Now()
	var cacheDur time.Duration
	var ldapDur time.Duration
	var userInfo *ldapclient.UserInfo
	var err error

	uid := req.UID

	logging.Infof("Looking up user by UID: %d", uid)

	userInfo, cacheDur, ldapDur, err = h.getUserByUIDTimed(uid)
	h.setCurrentCallDurations(req, cacheDur, ldapDur)
	if err != nil {
		logging.Infof("User lookup by UID failed for %d: %v", uid, err)
		if isNotFoundLookupError(err) {
			return getPasswdNotFoundResponse(), nil
		}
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

	// Serialize Winpasswd struct exactly like GETPWNAM to preserve wire layout.
	buf := new(bytes.Buffer)
	if err := binary.Write(buf, binary.LittleEndian, passwd); err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, err
	}

	copy(resp.Data[:], buf.Bytes())

	logging.Infof("User found by UID: %s (UID: %d)%s", userInfo.Username, uid, h.durationSuffix(time.Since(start), cacheDur, ldapDur))

	return resp, nil
}

// handleListUsers returns a comma-separated list of all Active Directory users.
// The list is returned in the ExtraData field of the response.
func (h *Handler) handleListUsers(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	start := time.Now()
	logging.Infof("Listing all users")
	if cachedResp, ok := h.listUsersCacheGet(); ok {
		cacheDur := time.Since(start)
		h.setCurrentCallDurations(req, cacheDur, 0)
		count := binary.LittleEndian.Uint32(cachedResp.Data[0:4])
		logging.Infof("Listed %d users%s [cache-hit]", count, h.durationSuffix(time.Since(start), cacheDur, 0))
		return cachedResp, nil
	}

	users, cacheDur, ldapDur, err := h.listUsersTimed()
	h.setCurrentCallDurations(req, cacheDur, ldapDur)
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
	h.listUsersCacheSet(resp.ExtraData, uint32(len(users)))

	logging.Infof("Listed %d users%s", len(users), h.durationSuffix(time.Since(start), cacheDur, ldapDur))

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
	if h.queries != nil {
		return h.queries.POSIXUsers(h.readContext())
	}
	if h.domainObj != nil {
		users, err := h.domainObj.ListPOSIXUsers()
		return filterExcludedUsers(users), err
	}
	return h.listUsers()
}

func packUserEnumeration(users []*ldapclient.UserInfo) (*protocol.WinbinddResponse, error) {
	buf := new(bytes.Buffer)
	seen := make(map[uint32]struct{}, len(users))
	for _, user := range users {
		if user == nil {
			return nil, &ldapattr.MappingError{Attribute: "enumeration", Kind: ldapattr.ErrInvalidMapping}
		}
		if strings.TrimSpace(user.Username) == "" {
			return nil, &ldapattr.MappingError{Attribute: "sAMAccountName", Kind: ldapattr.ErrInvalidMapping}
		}
		if err := ldapattr.ValidatePOSIXID(user.UID, "uidNumber"); err != nil {
			return nil, err
		}
		if err := ldapattr.ValidatePOSIXID(user.GID, "gidNumber"); err != nil {
			return nil, err
		}
		if _, duplicate := seen[user.UID]; duplicate {
			return nil, &ldapattr.MappingError{Attribute: "uidNumber", Kind: ldapattr.ErrAmbiguousMapping}
		}
		seen[user.UID] = struct{}{}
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

// handleGetPwSid looks up user information by Windows SID.
// This is similar to handleGetPwNam but uses SID instead of name.
func (h *Handler) handleGetPwSid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	sid := strings.TrimSpace(protocol.ExtractString(req.Agent[40:]))
	if len(req.CommandData) >= 256 {
		sid = strings.TrimSpace(protocol.ExtractString(req.CommandData[:256]))
	}
	if sid == "" || isKnownWinbindClientTag(sid) {
		sid = strings.TrimSpace(protocol.ExtractString(req.Data[:]))
	}
	if isKnownWinbindClientTag(sid) {
		sid = ""
	}
	if sid == "" {
		return getPasswdNotFoundResponse(), nil
	}

	logging.Infof("Looking up user by SID: %s", sid)

	userInfo, err := h.getUserBySID(sid)
	if err != nil {
		logging.Infof("User lookup by SID failed for %s: %v", sid, err)
		if isNotFoundLookupError(err) {
			return getPasswdNotFoundResponse(), nil
		}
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
	protocol.SetString(passwd.PWPasswd[:], "*")
	protocol.SetString(passwd.PWGecos[:], userInfo.Gecos)
	protocol.SetString(passwd.PWDir[:], userInfo.HomeDirectory)
	protocol.SetString(passwd.PWShell[:], userInfo.Shell)

	// Serialize passwd to response data
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	// Serialize Winpasswd struct in canonical wire layout.
	buf := new(bytes.Buffer)
	if err := binary.Write(buf, binary.LittleEndian, passwd); err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, err
	}
	copy(resp.Data[:], buf.Bytes())

	logging.Infof("User found by SID: %s (UID: %d, GID: %d)", userInfo.Username, userInfo.UID, userInfo.GID)

	return resp, nil
}
