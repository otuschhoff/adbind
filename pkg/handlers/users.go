package handlers

import (
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

const passwdRecordSize = 1288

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
		h.logger.Infof("GETPWNAM request resolved to empty username; returning not-found response shape")
		return getPasswdNotFoundResponse(), nil
	}

	h.logger.Infof("Looking up user: %s", username)

	userInfo, cacheDur, ldapDur, err = h.getUserByNameTimed(username)
	h.setCurrentCallDurations(req, cacheDur, ldapDur)
	if err != nil {
		h.logger.Infof("User lookup failed for %s: %v", username, err)
		if isNotFoundLookupError(err) {
			return getPasswdNotFoundResponse(), nil
		}
		return &protocol.WinbinddResponse{
			Result:        protocol.WinbindResultError,
			StructVersion: protocol.WinbindResponseStructVersion,
		}, err
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}

	serialized := encodePasswdRecord(userInfo, 'x')
	h.logger.Infof("DEBUG: Serialized passwd is %d bytes", len(serialized))
	h.logger.Infof("DEBUG: passwd.PWUID=%d at bytes 512-515: %v", userInfo.UID, serialized[512:516])
	h.logger.Infof("DEBUG: passwd.PWGID=%d at bytes 516-519: %v", userInfo.GID, serialized[516:520])
	copy(resp.Data[:], serialized[:])

	h.logger.Infof("User found: %s (UID: %d, GID: %d)%s", userInfo.Username, userInfo.UID, userInfo.GID, h.durationSuffix(time.Since(start), cacheDur, ldapDur))

	return resp, nil
}

func getPasswdNotFoundResponse() *protocol.WinbinddResponse {
	// Samba traces for GETPWNAM not-found use struct_version=0 with empty passwd payload.
	return &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultError,
		StructVersion: 0,
	}
}

// handleGetPwUid looks up user information by POSIX UID.
// It queries Active Directory and returns passwd structure data.
func (h *Handler) handleGetPwUID(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	start := time.Now()
	var cacheDur time.Duration
	var ldapDur time.Duration
	var userInfo *ldapclient.UserInfo
	var err error

	uid := req.UID

	h.logger.Infof("Looking up user by UID: %d", uid)

	userInfo, cacheDur, ldapDur, err = h.getUserByUIDTimed(uid)
	h.setCurrentCallDurations(req, cacheDur, ldapDur)
	if err != nil {
		h.logger.Infof("User lookup by UID failed for %d: %v", uid, err)
		if isNotFoundLookupError(err) {
			return getPasswdNotFoundResponse(), nil
		}
		return &protocol.WinbinddResponse{
			Result:        protocol.WinbindResultError,
			StructVersion: protocol.WinbindResponseStructVersion,
		}, err
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}

	record := encodePasswdRecord(userInfo, 'x')
	copy(resp.Data[:], record[:])

	h.logger.Infof("User found by UID: %s (UID: %d)%s", userInfo.Username, uid, h.durationSuffix(time.Since(start), cacheDur, ldapDur))

	return resp, nil
}

// handleListUsers returns a comma-separated list of all Active Directory users.
// The list is returned in the ExtraData field of the response.
func (h *Handler) handleListUsers(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	start := time.Now()
	h.logger.Infof("Listing all users")
	if cachedResp, ok := h.listUsersCacheGet(); ok {
		cacheDur := time.Since(start)
		h.setCurrentCallDurations(req, cacheDur, 0)
		count := binary.LittleEndian.Uint32(cachedResp.Data[0:4])
		h.logger.Infof("Listed %d users%s [cache-hit]", count, h.durationSuffix(time.Since(start), cacheDur, 0))
		return cachedResp, nil
	}

	users, cacheDur, ldapDur, err := h.listUsersTimed()
	h.setCurrentCallDurations(req, cacheDur, ldapDur)
	if err != nil {
		h.logger.Infof("Failed to list users: %v", err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WinbindResultError,
			StructVersion: protocol.WinbindResponseStructVersion,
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
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
		ExtraData:     []byte(userList.String()),
	}

	count, err := wireCount(len(users))
	if err != nil {
		return nil, err
	}
	binary.LittleEndian.PutUint32(resp.Data[0:4], count)
	h.listUsersCacheSet(resp.ExtraData, count)

	h.logger.Infof("Listed %d users%s", len(users), h.durationSuffix(time.Since(start), cacheDur, ldapDur))

	return resp, nil
}

// handleGetPwEnt returns the next passwd entry for enumeration.
// This is used by getpwent() to iterate through all users.
func (h *Handler) handleGetPwEnt(_ *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	h.logger.Infof("User enumeration requested (use LIST_USERS instead)")

	users, err := h.enumerateUsers()
	if err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, err
	}

	resp, packErr := packUserEnumeration(users)
	if packErr != nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, packErr
	}
	return resp, nil
}

func (h *Handler) enumerateUsers() ([]*ldapclient.UserInfo, error) {
	if h.queries != nil {
		users, err := h.queries.POSIXUsers(h.readContext())
		if err != nil {
			return users, fmt.Errorf("query POSIX users: %w", err)
		}
		return users, nil
	}
	if h.domainObj != nil {
		users, err := h.domainObj.ListPOSIXUsers()
		return filterExcludedUsers(users), err
	}
	return h.listUsers()
}

func packUserEnumeration(users []*ldapclient.UserInfo) (*protocol.WinbinddResponse, error) {
	count, err := wireCount(len(users))
	if err != nil {
		return nil, err
	}
	var extra []byte
	seen := make(map[uint32]struct{}, len(users))
	for _, user := range users {
		if user == nil {
			return nil, &ldapattr.MappingError{Attribute: "enumeration", Kind: ldapattr.ErrInvalidMapping}
		}
		if err := validateEnumerationName(user.Username); err != nil {
			return nil, err
		}
		if err := ldapattr.ValidatePOSIXID(user.UID, "uidNumber"); err != nil {
			return nil, fmt.Errorf("validate returned POSIX user ID: %w", err)
		}
		if err := ldapattr.ValidatePOSIXID(user.GID, "gidNumber"); err != nil {
			return nil, fmt.Errorf("validate returned POSIX primary group ID: %w", err)
		}
		if err := claimEnumerationID(seen, user.UID, "uidNumber"); err != nil {
			return nil, err
		}
		record := encodePasswdRecord(user, 'x')
		extra = append(extra, record[:]...)
	}

	resp := &protocol.WinbinddResponse{Result: protocol.WinbindResultOK, StructVersion: protocol.WinbindResponseStructVersion, ExtraData: extra}
	binary.LittleEndian.PutUint32(resp.Data[0:4], count)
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

	h.logger.Infof("Looking up user by SID: %s", sid)

	userInfo, err := h.getUserBySID(sid)
	if err != nil {
		h.logger.Infof("User lookup by SID failed for %s: %v", sid, err)
		if isNotFoundLookupError(err) {
			return getPasswdNotFoundResponse(), nil
		}
		return &protocol.WinbinddResponse{
			Result:        protocol.WinbindResultError,
			StructVersion: protocol.WinbindResponseStructVersion,
		}, err
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}

	record := encodePasswdRecord(userInfo, '*')
	copy(resp.Data[:], record[:])

	h.logger.Infof("User found by SID: %s (UID: %d, GID: %d)", userInfo.Username, userInfo.UID, userInfo.GID)

	return resp, nil
}

func encodePasswdRecord(user *ldapclient.UserInfo, passwordMarker byte) [passwdRecordSize]byte {
	var record [passwdRecordSize]byte
	protocol.SetString(record[:256], user.Username)
	record[256] = passwordMarker
	binary.LittleEndian.PutUint32(record[512:516], user.UID)
	binary.LittleEndian.PutUint32(record[516:520], user.GID)
	protocol.SetString(record[520:776], user.Gecos)
	protocol.SetString(record[776:1032], user.HomeDirectory)
	protocol.SetString(record[1032:], user.Shell)
	return record
}
