package handlers

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/internal/winbindxid"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

// handleGetUserSids returns the SIDs for a user (user SID + group SIDs).
// This is similar to handleGetGroups but returns SIDs instead of GIDs.
func (h *Handler) handleGetUserSids(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	if h.queries != nil {
		kind := identityquery.TokenSIDs
		if info, err := protocol.ResolveCommand(h.EffectiveProtocolVersion(), req); err == nil && info.Name == protocol.CmdNameGetUserDomGroups {
			kind = identityquery.DomainGroupSIDs
		}
		return h.handleQuerySIDSet(req, kind)
	}
	username, userSID, userInfo, err := h.resolveUserSIDExpansionTarget(req)
	if err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError}, err
	}
	if username == "" {
		username = userInfo.Username
	}

	sids, err := h.collectUserSIDList(username, userSID, true)
	if err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError}, err
	}
	_, _, native := protocol.NativeRequestLayout(req.Length)
	info, _ := protocol.ResolveCommand(h.EffectiveProtocolVersion(), req)
	if (native || h.EffectiveProtocolVersion() == 31) && info.Name == protocol.CmdNameGetUserDomGroups {
		sids = domainGroupSIDList(userSID, sids)
	}

	resp, err := buildSIDListResponse(req.Cmd, sids)
	if err != nil {
		return nil, err
	}
	h.logger.Infof("Found %d SIDs for user %s", len(sids), username)
	return resp, nil
}

func domainGroupSIDList(userSID string, candidates []string) []string {
	boundary := strings.LastIndexByte(userSID, '-')
	if boundary < 0 {
		return nil
	}
	domainSID := userSID[:boundary]
	result := make([]string, 0, len(candidates))
	for _, sid := range candidates {
		last := strings.LastIndexByte(sid, '-')
		if sid != userSID && last >= 0 && sid[:last] == domainSID {
			result = append(result, sid)
		}
	}
	return result
}

func (h *Handler) handleGetSidAliases(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	if h.queries != nil {
		return h.handleQuerySIDSet(req, identityquery.AliasSIDs)
	}
	username, userSID, userInfo, err := h.resolveUserSIDExpansionTarget(req)
	if err != nil {
		h.logger.Infof("SID aliases request could not resolve target: %v", err)
		return getSidAliasesEmptyResponse(req.Cmd), nil
	}
	if username == "" {
		username = userInfo.Username
	}

	sids, err := h.collectUserSIDList(username, userSID, false)
	if err != nil {
		h.logger.Infof("SID aliases request returned no aliases for %s: %v", username, err)
		return getSidAliasesEmptyResponse(req.Cmd), nil
	}
	if len(sids) == 0 {
		return getSidAliasesEmptyResponse(req.Cmd), nil
	}

	resp, err := buildSIDListResponse(req.Cmd, sids)
	if err != nil {
		return nil, err
	}
	h.logger.Infof("Found %d SID aliases for user %s", len(sids), username)
	return resp, nil
}

func getSidAliasesEmptyResponse(cmd uint32) *protocol.WinbinddResponse {
	if cmd == compatWinbinddGetSidAliases {
		// Samba cmd46 not-found traces use struct_version=0 and no extra_data.
		return &protocol.WinbinddResponse{
			Result:        protocol.WinbindResultError,
			StructVersion: 0,
		}
	}
	resp := &protocol.WinbinddResponse{Result: protocol.WinbindResultOK, StructVersion: protocol.WinbindResponseStructVersion}
	setSIDListCompatTrailer(resp, cmd)
	resp.ExtraData = []byte{0}
	return resp
}

func (h *Handler) resolveUserSIDExpansionTarget(req *protocol.WinbinddRequest) (string, string, *ldapclient.UserInfo, error) {
	targetSID, usernameFromRequest := sidExpansionRequestIdentity(req)
	username, userInfo, err := h.lookupSIDExpansionUser(req, targetSID, usernameFromRequest)
	if err != nil {
		return "", "", nil, err
	}

	if username == "" {
		username = userInfo.Username
	}
	userSID := strings.TrimSpace(userInfo.SID)
	if userSID == "" && targetSID != "" {
		userSID = targetSID
	}
	if userSID == "" && username != "" {
		if lookedUpSID, _, lookupErr := h.lookupName(username); lookupErr == nil {
			userSID = strings.TrimSpace(lookedUpSID)
		}
	}
	if userSID == "" {
		return "", "", nil, fmt.Errorf("no SID found for user %s", username)
	}

	return username, userSID, userInfo, nil
}

func sidExpansionRequestIdentity(req *protocol.WinbinddRequest) (string, string) {
	targetValue := strings.TrimSpace(protocol.ExtractString(req.Agent[40:]))
	if len(req.CommandData) >= 256 {
		targetValue = strings.TrimSpace(protocol.ExtractString(req.CommandData[:256]))
	}
	targetSID := ""
	usernameFromRequest := ""
	if strings.HasPrefix(targetValue, "S-") {
		targetSID = targetValue
	} else {
		usernameFromRequest = targetValue
	}
	if req.Cmd == compatWinbinddGetSidAliases || req.Cmd == compatWinbinddGetSidAliasesV2 {
		sidebandSID := strings.TrimSpace(strings.TrimRight(string(req.ExtraData), "\x00"))
		sidebandSID = strings.TrimSuffix(sidebandSID, "\n")
		if strings.HasPrefix(sidebandSID, "S-") {
			targetSID = sidebandSID
			usernameFromRequest = ""
		}
	}
	if isKnownWinbindClientTag(targetSID) {
		targetSID = ""
	}
	return targetSID, usernameFromRequest
}

func (h *Handler) lookupSIDExpansionUser(req *protocol.WinbinddRequest, targetSID, usernameFromRequest string) (string, *ldapclient.UserInfo, error) {
	if targetSID != "" {
		h.logger.Infof("Getting SIDs for user SID: %s", targetSID)
		userInfo, err := h.getUserBySID(targetSID)
		if err != nil {
			h.logger.Infof("Failed to get user info for SID %s: %v", targetSID, err)
			return "", nil, err
		}
		return userInfo.Username, userInfo, nil
	}
	username := usernameFromRequest
	if username == "" || isKnownWinbindClientTag(username) {
		username = protocol.ExtractString(req.Data[:])
	}
	if isKnownWinbindClientTag(username) {
		username = ""
	}

	if strings.TrimSpace(username) == "" {
		return "", nil, errors.New("no user identity in SID expansion request")
	}

	if idx := strings.Index(username, "\\"); h.queries == nil && idx != -1 {
		username = username[idx+1:]
	} else if idx := strings.Index(username, "@"); h.queries == nil && idx != -1 {
		username = username[:idx]
	}

	h.logger.Infof("Getting SIDs for user: %s", username)
	userInfo, err := h.getUserByName(username)
	if err != nil {
		h.logger.Infof("Failed to get user info for %s: %v", username, err)
		return "", nil, err
	}
	return username, userInfo, nil
}

func (h *Handler) collectUserSIDList(username, userSID string, includeUser bool) ([]string, error) {
	if h.queries != nil {
		if includeUser {
			return h.getUserSIDsBySID(userSID)
		}
		return h.getUserAliasSIDsBySID(userSID)
	}
	if !includeUser {
		if aliasSIDs, aliasErr := h.getUserAliasSIDsBySID(userSID); aliasErr == nil && len(aliasSIDs) > 0 {
			return aliasSIDs, nil
		}
		if sids := h.collectAliasSIDsFromLDAPClient(username, userSID); len(sids) > 0 {
			return sids, nil
		}
		return nil, fmt.Errorf("no SID aliases found for user %s", username)
	}

	if sids, sidErr := h.getUserSIDsBySID(userSID); sidErr == nil && len(sids) > 0 {
		return sids, nil
	}
	gids, err := h.groupsForSIDLookup(username)
	if err != nil {
		return nil, err
	}
	sids := h.userAndGroupSIDs(userSID, gids)
	if len(sids) == 0 {
		return nil, fmt.Errorf("no SID aliases found for user %s", username)
	}
	return sids, nil
}

func (h *Handler) groupsForSIDLookup(username string) ([]uint32, error) {
	gids, err := h.getUserGroups(username)
	if err != nil && h.ldapClient != nil {
		h.logger.Infof("Group lookup via primary backend failed for %s, falling back to injected LDAP client: %v", username, err)
		gids, err = h.ldapClient.GetUserGroups(username)
	}
	if err != nil {
		h.logger.Infof("Failed to get groups for %s: %v", username, err)
		return nil, fmt.Errorf("resolve user groups for SID lookup: %w", err)
	}
	return gids, nil
}

func (h *Handler) userAndGroupSIDs(userSID string, gids []uint32) []string {
	sids := make([]string, 0, len(gids)+1)
	seenSIDs := make(map[string]struct{}, len(gids)+1)
	appendSID := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seenSIDs[s]; ok {
			return
		}
		seenSIDs[s] = struct{}{}
		sids = append(sids, s)
	}
	appendSID(userSID)
	for _, gid := range gids {
		groupSid, err := h.gidToSID(gid)
		if err == nil {
			appendSID(groupSid)
		}
	}
	return sids
}

func (h *Handler) collectAliasSIDsFromLDAPClient(username, userSID string) []string {
	if h.ldapClient == nil {
		return nil
	}
	groups, err := h.ldapClient.ListGroups()
	if err != nil {
		return nil
	}

	username = strings.TrimSpace(username)
	userSID = strings.TrimSpace(userSID)
	if username == "" && userSID == "" {
		return nil
	}

	seen := make(map[string]struct{}, len(groups))
	aliases := make([]string, 0, len(groups))
	for _, group := range groups {
		if group == nil {
			continue
		}
		if !hasAliasMember(group.Members, username, userSID) {
			continue
		}
		sid := strings.TrimSpace(group.SID)
		if sid == "" || strings.EqualFold(sid, userSID) {
			continue
		}
		if _, ok := seen[sid]; ok {
			continue
		}
		seen[sid] = struct{}{}
		aliases = append(aliases, sid)
	}
	sort.Strings(aliases)
	return aliases
}

func hasAliasMember(members []string, username, userSID string) bool {
	for _, raw := range members {
		member := strings.TrimSpace(raw)
		if member == "" {
			continue
		}
		if strings.EqualFold(member, username) || strings.EqualFold(member, userSID) {
			return true
		}
		if idx := strings.LastIndexByte(member, '\\'); idx >= 0 && idx+1 < len(member) && strings.EqualFold(member[idx+1:], username) {
			return true
		}
	}
	return false
}

func buildSIDListResponse(cmd uint32, sids []string) (*protocol.WinbinddResponse, error) {
	count, err := wireCount(len(sids))
	if err != nil {
		return nil, err
	}
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
		ExtraData:     []byte(strings.Join(sids, "\n")),
	}
	binary.LittleEndian.PutUint32(resp.Data[0:4], count)
	setSIDListCompatTrailer(resp, cmd)
	return resp, nil
}

func setSIDListCompatTrailer(resp *protocol.WinbinddResponse, cmd uint32) {
	switch cmd {
	case compatWinbinddGetUserSIDs:
		copy(resp.Data[3992:4000], getUserSIDsCompatDataTail)
	case compatWinbinddGetUserDomGroups:
		copy(resp.Data[3992:4000], getUserDomGroupsCompatDataTail)
	case compatWinbinddGetSidAliases:
		copy(resp.Data[3992:4000], getSidAliasesCompatDataTail)
	case compatWinbinddGetSidAliasesV2:
		copy(resp.Data[3992:4000], getSidAliasesCompatV2DataTail)
	}
}

// handleLookupSid converts a Windows SID to an account name.
func (h *Handler) handleLookupSid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	sid := strings.TrimSpace(protocol.ExtractString(req.Agent[pamAgentTargetOffset:]))
	if len(req.CommandData) >= protocol.WinbindFixedStringLen {
		sid = strings.TrimSpace(protocol.ExtractString(req.CommandData[:protocol.WinbindFixedStringLen]))
	}
	if sid == "" {
		sid = strings.TrimSpace(protocol.ExtractString(req.Data[:]))
	}
	if sid == "" || !strings.HasPrefix(sid, "S-") {
		h.logger.Infof("LOOKUPSID received malformed SID %q, returning not-found compatibility response", sid)
		return getLookupSidNotFoundResponse(), nil
	}

	h.logger.Infof("Looking up SID: %s", sid)

	name, accountType, err := h.lookupSID(sid)
	if err != nil {
		h.logger.Infof("SID lookup failed for %s: %v", sid, err)
		if isNotFoundLookupError(err) {
			return getLookupSidNotFoundResponse(), nil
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

	// cmd21 LOOKUPSID response layout:
	//   data[0:256]   = domain
	//   data[256:512] = samAccountName
	//   data[512:516] = account_type (uint32 LE)
	domainName := h.lookupRIDsDomainName()
	if domainName == "" {
		domainName = strings.TrimSpace(h.domain)
	}
	protocol.SetString(resp.Data[0:protocol.WinbindFixedStringLen], domainName)
	protocol.SetString(resp.Data[protocol.WinbindFixedStringLen:protocol.WinbindFixedStringLen*2], strings.TrimSpace(name))
	// Keep the low 32 bits of the backend's account kind on the wire.
	binary.LittleEndian.PutUint32(resp.Data[protocol.WinbindFixedStringLen*2:], uint32(int64(accountType)&math.MaxUint32))

	h.logger.Infof("SID %s resolved to %s\\%s (type %d)", sid, domainName, name, accountType)

	return resp, nil
}

// handleLookupName converts an account name to a Windows SID.
func (h *Handler) handleLookupName(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	// For LOOKUPNAME, some wbinfo packets place domain in Agent[40:] and username in AgentExtra[40:].
	name := protocol.ExtractString(req.AgentExtra[pamAgentTargetOffset:])
	if name == "" {
		name = protocol.ExtractString(req.Agent[pamAgentTargetOffset:])
	}
	if name == "" {
		name = protocol.ExtractString(req.Data[:])
	}
	if len(req.CommandData) >= pamCmdDataMinBytes {
		name = protocol.ExtractString(req.CommandData[protocol.WinbindFixedStringLen:pamCmdDataMinBytes])
	}
	if h.queries != nil {
		if selector := lookupNameDomainSelector(req); selector != "" {
			qualified, err := h.queries.QualifiedName(selector, name)
			if err != nil {
				return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, fmt.Errorf("resolve qualified account name: %w", err)
			}
			name = qualified
		}
	}

	if h.queries == nil {
		name = unqualifiedLegacyName(name)
	}

	h.logger.Infof("Looking up name: %s", name)

	sid, accountType, err := h.lookupName(name)
	if err != nil {
		h.logger.Infof("Name lookup failed for %s: %v", name, err)
		if isNotFoundLookupError(err) {
			return getLookupNameNotFoundResponse(), nil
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

	protocol.SetString(resp.Data[:], sid)
	// LOOKUPNAME uses a single byte for the same backend value.
	resp.Data[protocol.WinbindFixedStringLen] = byte(accountType & math.MaxUint8)

	h.logger.Infof("Name %s resolved to SID %s (type %d)", name, sid, accountType)

	return resp, nil
}

func lookupNameDomainSelector(req *protocol.WinbinddRequest) string {
	if len(req.CommandData) >= pamCmdDataMinBytes {
		return protocol.ExtractString(req.CommandData[:protocol.WinbindFixedStringLen])
	}
	if protocol.ExtractString(req.AgentExtra[pamAgentTargetOffset:]) != "" {
		if agent := protocol.ExtractString(req.Agent[pamAgentTargetOffset:]); !isKnownWinbindClientTag(agent) {
			return agent
		}
	}
	return protocol.ExtractString(req.Domain[:])
}

func unqualifiedLegacyName(name string) string {
	if _, account, ok := strings.Cut(name, "\\"); ok {
		return account
	}
	account, _, _ := strings.Cut(name, "@")
	return account
}

func getLookupNameNotFoundResponse() *protocol.WinbinddResponse {
	// Samba traces for LOOKUPNAME not-found use struct_version=0 with empty payload.
	return &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultError,
		StructVersion: 0,
	}
}

func getLookupSidNotFoundResponse() *protocol.WinbinddResponse {
	// Samba traces for LOOKUPSID not-found use struct_version=0 with empty payload.
	return &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultError,
		StructVersion: 0,
	}
}

// handleSidToUID converts a Windows SID to a Unix UID.
func (h *Handler) handleSidToUID(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	sid, compatCmd25 := sidToUIDSIDFromRequest(req)
	if compatCmd25 {
		return h.handleSidToXIDCompat(sid)
	}

	h.logger.Infof("Converting SID to UID: %s", sid)

	uid, err := h.sidToUID(sid)
	if err != nil {
		h.logger.Infof("SID to UID conversion failed for %s: %v", sid, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WinbindResultError,
			StructVersion: protocol.WinbindResponseStructVersion,
		}, err
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}

	// Store UID in data field as uint32
	binary.LittleEndian.PutUint32(resp.Data[:4], uid)

	h.logger.Infof("SID %s converted to UID %d", sid, uid)

	return resp, nil
}

// handleSidToXIDCompat emits cmd25 SID2XID responses as newline-delimited
// XID tokens in extra_data, preferring user identity and falling back to group.
func (h *Handler) handleSidToXIDCompat(sid string) (*protocol.WinbinddResponse, error) {
	if h.queries != nil {
		return h.querySidToXIDCompat(sid)
	}
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}
	copy(resp.Data[3992:4000], sidToUIDCompatDataTail)

	if user, userErr := h.getUserBySID(sid); userErr == nil && user != nil {
		resp.ExtraData = fmt.Appendf(nil, "U%d\n\x00", user.UID)
		h.logger.Infof("SID %s converted to UID %d (cmd25 SID2XID compat extra-data format)", sid, user.UID)
		return resp, nil
	}

	if data := h.legacySIDXIDByName(sid); data != nil {
		resp.ExtraData = data
		return resp, nil
	}

	if uid, uidErr := h.sidToUID(sid); uidErr == nil {
		resp.ExtraData = fmt.Appendf(nil, "U%d\n\x00", uid)
		h.logger.Infof("SID %s converted to UID %d (cmd25 SID2XID compat extra-data format)", sid, uid)
		return resp, nil
	}

	if gid, gidErr := h.sidToGID(sid); gidErr == nil {
		resp.ExtraData = fmt.Appendf(nil, "G%d\n\x00", gid)
		h.logger.Infof("SID %s converted to GID %d (cmd25 SID2XID compat extra-data format)", sid, gid)
		return resp, nil
	}

	return getSidToUIDCompatNotFoundResponse(), nil
}

func (h *Handler) legacySIDXIDByName(sid string) []byte {
	name, accountType, err := h.lookupSID(sid)
	if err != nil {
		return nil
	}
	switch accountType {
	case 1:
		if user, err := h.getUserByName(name); err == nil && user != nil {
			h.logger.Infof("SID %s converted to UID %d (cmd25 SID2XID compat extra-data format)", sid, user.UID)
			return fmt.Appendf(nil, "U%d\n\x00", user.UID)
		}
	case 2:
		if group, err := h.getGroupByName(name); err == nil && group != nil {
			h.logger.Infof("SID %s converted to GID %d (cmd25 SID2XID compat extra-data format)", sid, group.GID)
			return fmt.Appendf(nil, "G%d\n\x00", group.GID)
		}
	}
	return nil
}

func (h *Handler) querySidToXIDCompat(sid string) (*protocol.WinbinddResponse, error) {
	account, err := h.queries.LookupSID(h.readContext(), sid)
	if identityquery.CodeOf(err) == identityquery.NotFound {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultOK, StructVersion: protocol.WinbindResponseStructVersion, ExtraData: []byte("\n\x00")}, nil
	}
	if err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, fmt.Errorf("resolve account for SID-to-ID mapping: %w", err)
	}
	id, err := h.queries.SIDToUnixID(h.readContext(), account.SID, account.Kind)
	if err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, fmt.Errorf("resolve POSIX ID from SID: %w", err)
	}
	prefix := "U"
	if id.Kind == identityquery.Group {
		prefix = "G"
	}
	return &protocol.WinbinddResponse{
		Result: protocol.WinbindResultOK, StructVersion: protocol.WinbindResponseStructVersion,
		ExtraData: fmt.Appendf(nil, "%s%d\n\x00", prefix, id.Value),
	}, nil
}

func getSidToUIDCompatNotFoundResponse() *protocol.WinbinddResponse {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
		ExtraData:     []byte("\n\x00"),
	}
	copy(resp.Data[3992:4000], sidToUIDCompatNotFoundDataTail)
	return resp
}

// handleSidToGid converts a Windows SID to a Unix GID.
func (h *Handler) handleSidToGid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	sid := protocol.ExtractString(req.Data[:])

	h.logger.Infof("Converting SID to GID: %s", sid)

	gid, err := h.sidToGID(sid)
	if err != nil {
		h.logger.Infof("SID to GID conversion failed for %s: %v", sid, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WinbindResultError,
			StructVersion: protocol.WinbindResponseStructVersion,
		}, err
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}

	// Store GID in data field as uint32
	binary.LittleEndian.PutUint32(resp.Data[:4], gid)

	h.logger.Infof("SID %s converted to GID %d", sid, gid)

	return resp, nil
}

// handleUIDToSid converts a Unix UID to a Windows SID.
func (h *Handler) handleUIDToSid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	uid := req.UID

	h.logger.Infof("Converting UID to SID: %d", uid)

	sid, err := h.uidToSID(uid)
	if err != nil {
		h.logger.Infof("UID to SID conversion failed for %d: %v", uid, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WinbindResultError,
			StructVersion: protocol.WinbindResponseStructVersion,
		}, err
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}

	protocol.SetString(resp.Data[:], sid)

	h.logger.Infof("UID %d converted to SID %s", uid, sid)

	return resp, nil
}

// handleGidToSid converts a Unix GID to a Windows SID.
func (h *Handler) handleGidToSid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	gid := req.GID

	h.logger.Infof("Converting GID to SID: %d", gid)

	sid, err := h.gidToSID(gid)
	if err != nil {
		h.logger.Infof("GID to SID conversion failed for %d: %v", gid, err)
		return &protocol.WinbinddResponse{
			Result:        protocol.WinbindResultError,
			StructVersion: protocol.WinbindResponseStructVersion,
		}, err
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
	}

	protocol.SetString(resp.Data[:], sid)

	h.logger.Infof("GID %d converted to SID %s", gid, sid)

	return resp, nil
}

// handleXIDsToSIDs converts newline-delimited XID tokens (U<uid>/G<gid>/B<id>) to SID strings.
// Request payload is expected in ExtraData when present.
func (h *Handler) handleXIDsToSIDs(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	xids, err := h.xidRequestTokens(req)
	if err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, err
	}
	if len(xids) == 0 {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, errors.New("xids_to_sids request contained no valid XID tokens")
	}

	sids := make([]string, 0, len(xids))
	for _, xid := range xids {
		switch xid.kind {
		case 'U', 'G':
			sid, err := h.singleXIDToSID(xid)
			if err != nil {
				return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, err
			}
			sids = append(sids, sid)
		case 'B':
			withBoth, lookupErr := h.appendBothXIDSIDs(sids, xid.id)
			if lookupErr != nil {
				return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, lookupErr
			}
			sids = withBoth
		}
	}

	return &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
		ExtraData:     formatXIDsToSIDsExtraData(sids),
	}, nil
}

func (h *Handler) xidRequestTokens(req *protocol.WinbinddRequest) ([]xidToken, error) {
	if h.queries != nil {
		payload := req.ExtraData
		if len(payload) == 0 {
			payload = req.Data[:]
		}
		return parseQueryXIDTokens(payload)
	}
	xids := parseXIDTokens(req.ExtraData)
	if len(xids) == 0 {
		// Some callers may pass token strings in the fixed data area.
		xids = parseXIDTokens(req.Data[:])
	}
	return xids, nil
}

func (h *Handler) singleXIDToSID(xid xidToken) (string, error) {
	lookup, label := h.uidToSID, "uid"
	if xid.kind == 'G' {
		lookup, label = h.gidToSID, "gid"
	}
	sid, err := lookup(xid.id)
	if err == nil {
		return sid, nil
	}
	if h.queries != nil && !isNotFoundLookupError(err) {
		return "", err
	}
	h.logger.Infof("XIDS_TO_SIDS %s conversion failed for %d: %v", label, xid.id, err)
	return "-", nil
}

func (h *Handler) appendBothXIDSIDs(sids []string, id uint32) ([]string, error) {
	uidSID, uidErr := h.uidToSID(id)
	gidSID, gidErr := h.gidToSID(id)
	if h.queries != nil {
		if uidErr != nil && !isNotFoundLookupError(uidErr) {
			return nil, uidErr
		}
		if gidErr != nil && !isNotFoundLookupError(gidErr) {
			return nil, gidErr
		}
		if uidErr == nil && gidErr == nil && uidSID != gidSID {
			return nil, &identityquery.Error{Code: identityquery.Ambiguous, Cause: ldapattr.ErrAmbiguousMapping}
		}
	}
	if uidErr != nil && gidErr != nil {
		h.logger.Infof("XIDS_TO_SIDS both conversion failed for %d: uidErr=%v gidErr=%v", id, uidErr, gidErr)
		return append(sids, "-"), nil
	}
	if uidErr == nil {
		sids = append(sids, uidSID)
	}
	if gidErr == nil && gidSID != uidSID {
		sids = append(sids, gidSID)
	}
	return sids, nil
}

func formatXIDsToSIDsExtraData(sids []string) []byte {
	if len(sids) == 0 {
		return nil
	}
	formatted := strings.Join(sids, "\n") + "\n\x00"
	return []byte(formatted)
}

type xidToken struct {
	kind byte
	id   uint32
}

func parseXIDTokens(payload []byte) []xidToken {
	trimmed := strings.TrimSpace(strings.TrimRight(string(payload), "\x00"))
	if trimmed == "" {
		return nil
	}

	parts := strings.Split(trimmed, "\n")
	out := make([]xidToken, 0, len(parts))
	for _, token := range parts {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		xid, ok := parseXIDToken(token)
		if !ok {
			continue
		}
		out = append(out, xid)
	}

	if len(out) == 0 {
		return nil
	}
	return out
}

func parseXIDToken(token string) (xidToken, bool) {
	kind, id, ok := winbindxid.ParseToken(token)
	return xidToken{kind: kind, id: id}, ok
}

func parseCmd23RIDList(req *protocol.WinbinddRequest) []uint32 {
	if req == nil {
		return nil
	}

	rids := make([]uint32, 0, 4)
	seen := make(map[uint32]struct{}, 4)
	appendRID := func(rid uint32) {
		if rid == 0 {
			return
		}
		if _, ok := seen[rid]; ok {
			return
		}
		seen[rid] = struct{}{}
		rids = append(rids, rid)
	}

	if req.ExtraLen > 0 && len(req.ExtraData) > 0 {
		payload := strings.TrimSpace(strings.TrimRight(string(req.ExtraData), "\x00"))
		tokens := strings.FieldsFuncSeq(payload, func(r rune) bool {
			return r == '\n' || r == ',' || r == ' ' || r == '\t' || r == '\r'
		})
		for token := range tokens {
			if v, err := strconv.ParseUint(strings.TrimSpace(token), 10, 32); err == nil {
				appendRID(uint32(v))
			}
		}
	}

	appendRID(binary.LittleEndian.Uint32(req.Data[:4]))

	return rids
}

func (h *Handler) lookupRIDsDomainName() string {
	if name, err := h.getNetbiosName(); err == nil && strings.TrimSpace(name) != "" {
		return strings.TrimSpace(name)
	}
	if h.config == nil {
		return strings.TrimSpace(h.domain)
	}
	if name := strings.TrimSpace(h.config.Domain.NetbiosName); name != "" {
		return name
	}
	return strings.TrimSpace(h.domain)
}

func (h *Handler) handleLookupRIDsCompat(req *protocol.WinbinddRequest, ridList []uint32) (*protocol.WinbinddResponse, error) {
	domainSID, err := h.lookupRIDsDomainSID(req)
	if err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, err
	}
	extra, resolved, err := h.lookupRIDEntries(domainSID, ridList)
	if err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, err
	}
	if resolved == 0 {
		if h.queries != nil {
			return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion},
				&identityquery.Error{Code: identityquery.NotFound, Cause: ldapattr.ErrIdentityNotFound}
		}
		h.logger.Infof("LOOKUPRIDS cmd23 found no accounts for domain SID %s", domainSID)
		return getLookupRIDsNotFoundResponse(), nil
	}

	resp := &protocol.WinbinddResponse{Result: protocol.WinbindResultOK, StructVersion: protocol.WinbindResponseStructVersion}
	if domainName := h.lookupRIDsDomainName(); domainName != "" {
		protocol.SetString(resp.Data[:], domainName)
	}
	if h.queries == nil {
		copy(resp.Data[3992:4000], lookupRIDsCompatDataTail)
	}
	resp.ExtraData = extra

	h.logger.Infof("LOOKUPRIDS cmd23 resolved %d entries for domain SID %s", resolved, domainSID)
	return resp, nil
}

func (h *Handler) lookupRIDsDomainSID(req *protocol.WinbinddRequest) (string, error) {
	domainSID := strings.TrimSpace(protocol.ExtractString(req.Agent[40:]))
	if len(req.CommandData) >= 256 {
		domainSID = strings.TrimSpace(protocol.ExtractString(req.CommandData[:256]))
	}
	if domainSID == "" {
		if sid, err := h.getDomainSID(); err == nil {
			domainSID = strings.TrimSpace(sid)
		} else if h.queries != nil {
			return "", err
		}
	}
	if domainSID == "" {
		return "", errors.New("lookuprids missing domain SID")
	}
	return domainSID, nil
}

func (h *Handler) lookupRIDEntries(domainSID string, ridList []uint32) ([]byte, int, error) {
	var extra bytes.Buffer
	resolved := 0
	for _, rid := range ridList {
		targetSID := fmt.Sprintf("%s-%d", domainSID, rid)
		name, accountType, err := h.lookupSID(targetSID)
		if h.queries != nil && err != nil && !isNotFoundLookupError(err) {
			return nil, 0, err
		}
		if err != nil || strings.TrimSpace(name) == "" {
			continue
		}
		if accountType <= 0 {
			accountType = 1
		}
		fmt.Fprintf(&extra, "%d %s\n", accountType, strings.TrimSpace(name))
		resolved++
	}
	extra.WriteByte(0)
	return extra.Bytes(), resolved, nil
}

func getLookupRIDsNotFoundResponse() *protocol.WinbinddResponse {
	// Samba cmd23 not-found traces carry a synthetic machine-account row in
	// extra_data: "8 (null)\n\x00".
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultError,
		StructVersion: protocol.WinbindResponseStructVersion,
		ExtraData:     []byte("8 (null)\n\x00"),
	}
	copy(resp.Data[3992:4000], lookupRIDsCompatNotFoundDataTail)
	return resp
}
