package handlers

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

// handleGetUserSids returns the SIDs for a user (user SID + group SIDs).
// This is similar to handleGetGroups but returns SIDs instead of GIDs.
func (h *Handler) handleGetUserSids(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	if h.queries != nil {
		kind := identityquery.TokenSIDs
		if info, err := protocol.ResolveCommand(h.EffectiveProtocolVersion(), req); err == nil && info.Name == "GETUSERDOMGROUPS" {
			kind = identityquery.DomainGroupSIDs
		}
		return h.handleQuerySIDSet(req, kind)
	}
	username, userSID, userInfo, err := h.resolveUserSIDExpansionTarget(req)
	if err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR}, err
	}
	if username == "" {
		username = userInfo.Username
	}

	sids, err := h.collectUserSIDList(username, userSID, true)
	if err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR}, err
	}
	_, _, native := protocol.NativeRequestLayout(req.Length)
	info, _ := protocol.ResolveCommand(h.EffectiveProtocolVersion(), req)
	if (native || h.EffectiveProtocolVersion() == 31) && info.Name == "GETUSERDOMGROUPS" {
		sids = domainGroupSIDList(userSID, sids)
	}

	resp := buildSIDListResponse(req.Cmd, sids)
	logging.Infof("Found %d SIDs for user %s", len(sids), username)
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
		logging.Infof("SID aliases request could not resolve target: %v", err)
		return getSidAliasesEmptyResponse(req.Cmd), nil
	}
	if username == "" {
		username = userInfo.Username
	}

	sids, err := h.collectUserSIDList(username, userSID, false)
	if err != nil {
		logging.Infof("SID aliases request returned no aliases for %s: %v", username, err)
		return getSidAliasesEmptyResponse(req.Cmd), nil
	}
	if len(sids) == 0 {
		return getSidAliasesEmptyResponse(req.Cmd), nil
	}

	resp := buildSIDListResponse(req.Cmd, sids)
	logging.Infof("Found %d SID aliases for user %s", len(sids), username)
	return resp, nil
}

func getSidAliasesEmptyResponse(cmd uint32) *protocol.WinbinddResponse {
	if cmd == compatWinbinddGetSidAliases {
		// Samba cmd46 not-found traces use struct_version=0 and no extra_data.
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 0,
		}
	}
	resp := buildSIDListResponse(cmd, nil)
	resp.ExtraData = []byte{0}
	return resp
}

func (h *Handler) resolveUserSIDExpansionTarget(req *protocol.WinbinddRequest) (string, string, *ldapclient.UserInfo, error) {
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

	var (
		username string
		userInfo *ldapclient.UserInfo
		err      error
	)

	if targetSID != "" {
		logging.Infof("Getting SIDs for user SID: %s", targetSID)
		userInfo, err = h.getUserBySID(targetSID)
		if err != nil {
			logging.Infof("Failed to get user info for SID %s: %v", targetSID, err)
			return "", "", nil, err
		}
		username = userInfo.Username
	} else {
		username = usernameFromRequest
		if username == "" || isKnownWinbindClientTag(username) {
			username = protocol.ExtractString(req.Data[:])
		}
		if isKnownWinbindClientTag(username) {
			username = ""
		}

		if strings.TrimSpace(username) == "" {
			return "", "", nil, fmt.Errorf("no user identity in SID expansion request")
		}

		if idx := strings.Index(username, "\\"); h.queries == nil && idx != -1 {
			username = username[idx+1:]
		} else if idx := strings.Index(username, "@"); h.queries == nil && idx != -1 {
			username = username[:idx]
		}

		logging.Infof("Getting SIDs for user: %s", username)

		userInfo, err = h.getUserByName(username)
		if err != nil {
			logging.Infof("Failed to get user info for %s: %v", username, err)
			return "", "", nil, err
		}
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
		if includeUser {
			return sids, nil
		}
		filtered := make([]string, 0, len(sids))
		for _, sid := range sids {
			sid = strings.TrimSpace(sid)
			if sid == "" || strings.EqualFold(sid, userSID) {
				continue
			}
			filtered = append(filtered, sid)
		}
		if len(filtered) > 0 {
			return filtered, nil
		}
	}

	gids, err := h.getUserGroups(username)
	if err != nil {
		if h.ldapClient != nil {
			logging.Infof("Group lookup via primary backend failed for %s, falling back to injected LDAP client: %v", username, err)
			gids, err = h.ldapClient.GetUserGroups(username)
		}
		if err != nil {
			logging.Infof("Failed to get groups for %s: %v", username, err)
			return nil, fmt.Errorf("resolve user groups for SID lookup: %w", err)
		}
	}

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
	if includeUser {
		appendSID(userSID)
	}
	for _, gid := range gids {
		groupSid, err := h.gidToSID(gid)
		if err == nil {
			appendSID(groupSid)
		}
	}
	if len(sids) == 0 {
		return nil, fmt.Errorf("no SID aliases found for user %s", username)
	}
	return sids, nil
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
		matched := false
		for _, member := range group.Members {
			member = strings.TrimSpace(member)
			if member == "" {
				continue
			}
			if strings.EqualFold(member, username) || strings.EqualFold(member, userSID) {
				matched = true
				break
			}
			if idx := strings.LastIndex(member, "\\"); idx >= 0 && idx+1 < len(member) && strings.EqualFold(member[idx+1:], username) {
				matched = true
				break
			}
		}
		if !matched {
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

func buildSIDListResponse(cmd uint32, sids []string) *protocol.WinbinddResponse {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
		ExtraData:     []byte(strings.Join(sids, "\n")),
	}
	binary.LittleEndian.PutUint32(resp.Data[0:4], uint32(len(sids)))
	switch cmd {
	case compatWinbinddGetUserSIDs:
		copy(resp.Data[3992:4000], getUserSIDsCompatDataTail[:])
	case compatWinbinddGetUserDomGroups:
		copy(resp.Data[3992:4000], getUserDomGroupsCompatDataTail[:])
	case compatWinbinddGetSidAliases:
		copy(resp.Data[3992:4000], getSidAliasesCompatDataTail[:])
	case compatWinbinddGetSidAliasesV2:
		copy(resp.Data[3992:4000], getSidAliasesCompatV2DataTail[:])
	}
	return resp
}

// handleLookupSid converts a Windows SID to an account name.
func (h *Handler) handleLookupSid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	sid := strings.TrimSpace(protocol.ExtractString(req.Agent[40:]))
	if len(req.CommandData) >= 256 {
		sid = strings.TrimSpace(protocol.ExtractString(req.CommandData[:256]))
	}
	if sid == "" {
		sid = strings.TrimSpace(protocol.ExtractString(req.Data[:]))
	}
	if sid == "" || !strings.HasPrefix(sid, "S-") {
		logging.Infof("LOOKUPSID received malformed SID %q, returning not-found compatibility response", sid)
		return getLookupSidNotFoundResponse(), nil
	}

	logging.Infof("Looking up SID: %s", sid)

	name, accountType, err := h.lookupSID(sid)
	if err != nil {
		logging.Infof("SID lookup failed for %s: %v", sid, err)
		if isNotFoundLookupError(err) {
			return getLookupSidNotFoundResponse(), nil
		}
		return &protocol.WinbinddResponse{
			Result:        protocol.WINBINDD_ERROR,
			StructVersion: 2,
		}, err
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}

	// cmd21 LOOKUPSID response layout:
	//   data[0:256]   = domain
	//   data[256:512] = samAccountName
	//   data[512:516] = account_type (uint32 LE)
	domainName := h.lookupRIDsDomainName()
	if domainName == "" {
		domainName = strings.TrimSpace(h.domain)
	}
	protocol.SetString(resp.Data[0:protocol.FSTRING_LEN], domainName)
	protocol.SetString(resp.Data[protocol.FSTRING_LEN:protocol.FSTRING_LEN*2], strings.TrimSpace(name))
	binary.LittleEndian.PutUint32(resp.Data[protocol.FSTRING_LEN*2:protocol.FSTRING_LEN*2+4], uint32(accountType))

	logging.Infof("SID %s resolved to %s\\%s (type %d)", sid, domainName, name, accountType)

	return resp, nil
}

// handleLookupName converts an account name to a Windows SID.
func (h *Handler) handleLookupName(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	// For LOOKUPNAME, some wbinfo packets place domain in Agent[40:] and username in AgentExtra[40:].
	name := protocol.ExtractString(req.AgentExtra[40:])
	if name == "" {
		name = protocol.ExtractString(req.Agent[40:])
	}
	if name == "" {
		name = protocol.ExtractString(req.Data[:])
	}
	if len(req.CommandData) >= 512 {
		name = protocol.ExtractString(req.CommandData[256:512])
	}
	if h.queries != nil {
		domainName := protocol.ExtractString(req.Domain[:])
		if len(req.CommandData) >= 512 {
			domainName = protocol.ExtractString(req.CommandData[:256])
		} else if protocol.ExtractString(req.AgentExtra[40:]) != "" {
			agentDomain := protocol.ExtractString(req.Agent[40:])
			if !isKnownWinbindClientTag(agentDomain) {
				domainName = agentDomain
			}
		}
		if domainName != "" {
			qualified, err := h.queries.QualifiedName(domainName, name)
			if err != nil {
				return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, fmt.Errorf("resolve qualified account name: %w", err)
			}
			name = qualified
		}
	}

	// Strip domain prefix if present
	if idx := strings.Index(name, "\\"); h.queries == nil && idx != -1 {
		name = name[idx+1:]
	} else if idx := strings.Index(name, "@"); h.queries == nil && idx != -1 {
		name = name[:idx]
	}

	logging.Infof("Looking up name: %s", name)

	sid, accountType, err := h.lookupName(name)
	if err != nil {
		logging.Infof("Name lookup failed for %s: %v", name, err)
		if isNotFoundLookupError(err) {
			return getLookupNameNotFoundResponse(), nil
		}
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

func getLookupNameNotFoundResponse() *protocol.WinbinddResponse {
	// Samba traces for LOOKUPNAME not-found use struct_version=0 with empty payload.
	return &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_ERROR,
		StructVersion: 0,
	}
}

func getLookupSidNotFoundResponse() *protocol.WinbinddResponse {
	// Samba traces for LOOKUPSID not-found use struct_version=0 with empty payload.
	return &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_ERROR,
		StructVersion: 0,
	}
}

// handleSidToUid converts a Windows SID to a Unix UID.
func (h *Handler) handleSidToUid(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	sid, compatCmd25 := sidToUIDSIDFromRequest(req)
	if compatCmd25 {
		return h.handleSidToXIDCompat(sid)
	}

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
	binary.LittleEndian.PutUint32(resp.Data[:4], uid)

	logging.Infof("SID %s converted to UID %d", sid, uid)

	return resp, nil
}

// handleSidToXIDCompat emits cmd25 SID2XID responses as newline-delimited
// XID tokens in extra_data, preferring user identity and falling back to group.
func (h *Handler) handleSidToXIDCompat(sid string) (*protocol.WinbinddResponse, error) {
	if h.queries != nil {
		account, err := h.queries.LookupSID(h.readContext(), sid)
		if err != nil {
			if identityquery.CodeOf(err) == identityquery.NotFound {
				return &protocol.WinbinddResponse{Result: protocol.WINBINDD_OK, StructVersion: 2, ExtraData: []byte("\n\x00")}, nil
			}
			return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, fmt.Errorf("resolve account for SID-to-ID mapping: %w", err)
		}
		id, err := h.queries.SIDToUnixID(h.readContext(), account.SID, account.Kind)
		if err != nil {
			return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, fmt.Errorf("resolve POSIX ID from SID: %w", err)
		}
		prefix := "U"
		if id.Kind == identityquery.Group {
			prefix = "G"
		}
		return &protocol.WinbinddResponse{
			Result: protocol.WINBINDD_OK, StructVersion: 2,
			ExtraData: fmt.Appendf(nil, "%s%d\n\x00", prefix, id.Value),
		}, nil
	}
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
	}
	copy(resp.Data[3992:4000], sidToUIDCompatDataTail[:])

	if user, userErr := h.getUserBySID(sid); userErr == nil && user != nil {
		resp.ExtraData = fmt.Appendf(nil, "U%d\n\x00", user.UID)
		logging.Infof("SID %s converted to UID %d (cmd25 SID2XID compat extra-data format)", sid, user.UID)
		return resp, nil
	}

	if name, accountType, lookupErr := h.lookupSID(sid); lookupErr == nil {
		if accountType == 1 {
			if user, userErr := h.getUserByName(name); userErr == nil && user != nil {
				resp.ExtraData = fmt.Appendf(nil, "U%d\n\x00", user.UID)
				logging.Infof("SID %s converted to UID %d (cmd25 SID2XID compat extra-data format)", sid, user.UID)
				return resp, nil
			}
		}
		if accountType == 2 {
			if group, groupErr := h.getGroupByName(name); groupErr == nil && group != nil {
				resp.ExtraData = fmt.Appendf(nil, "G%d\n\x00", group.GID)
				logging.Infof("SID %s converted to GID %d (cmd25 SID2XID compat extra-data format)", sid, group.GID)
				return resp, nil
			}
		}
	}

	if uid, uidErr := h.sidToUID(sid); uidErr == nil {
		resp.ExtraData = fmt.Appendf(nil, "U%d\n\x00", uid)
		logging.Infof("SID %s converted to UID %d (cmd25 SID2XID compat extra-data format)", sid, uid)
		return resp, nil
	}

	if gid, gidErr := h.sidToGID(sid); gidErr == nil {
		resp.ExtraData = fmt.Appendf(nil, "G%d\n\x00", gid)
		logging.Infof("SID %s converted to GID %d (cmd25 SID2XID compat extra-data format)", sid, gid)
		return resp, nil
	}

	return getSidToUIDCompatNotFoundResponse(), nil
}

func getSidToUIDCompatNotFoundResponse() *protocol.WinbinddResponse {
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
		ExtraData:     []byte("\n\x00"),
	}
	copy(resp.Data[3992:4000], sidToUIDCompatNotFoundDataTail[:])
	return resp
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
	binary.LittleEndian.PutUint32(resp.Data[:4], gid)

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

// handleXIDsToSIDs converts newline-delimited XID tokens (U<uid>/G<gid>/B<id>) to SID strings.
// Request payload is expected in ExtraData when present.
func (h *Handler) handleXIDsToSIDs(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	xids := parseXIDTokens(req.ExtraData)
	if len(xids) == 0 {
		// Some callers may pass token strings in the fixed data area.
		xids = parseXIDTokens(req.Data[:])
	}
	if h.queries != nil {
		payload := req.ExtraData
		if len(payload) == 0 {
			payload = req.Data[:]
		}
		var err error
		xids, err = parseQueryXIDTokens(payload)
		if err != nil {
			return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, err
		}
	}
	if len(xids) == 0 {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, fmt.Errorf("xids_to_sids request contained no valid XID tokens")
	}

	sids := make([]string, 0, len(xids))
	for _, xid := range xids {
		switch xid.kind {
		case 'U':
			sid, err := h.uidToSID(xid.id)
			if err != nil {
				if h.queries != nil && !isNotFoundLookupError(err) {
					return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, err
				}
				logging.Infof("XIDS_TO_SIDS uid conversion failed for %d: %v", xid.id, err)
				sids = append(sids, "-")
				continue
			}
			sids = append(sids, sid)
		case 'G':
			sid, err := h.gidToSID(xid.id)
			if err != nil {
				if h.queries != nil && !isNotFoundLookupError(err) {
					return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, err
				}
				logging.Infof("XIDS_TO_SIDS gid conversion failed for %d: %v", xid.id, err)
				sids = append(sids, "-")
				continue
			}
			sids = append(sids, sid)
		case 'B':
			uidSID, uidErr := h.uidToSID(xid.id)
			gidSID, gidErr := h.gidToSID(xid.id)
			if h.queries != nil {
				for _, err := range []error{uidErr, gidErr} {
					if err != nil && !isNotFoundLookupError(err) {
						return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, err
					}
				}
				if uidErr == nil && gidErr == nil && uidSID != gidSID {
					return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2},
						&identityquery.Error{Code: identityquery.Ambiguous, Cause: ldapattr.ErrAmbiguousMapping}
				}
			}
			if uidErr != nil && gidErr != nil {
				logging.Infof("XIDS_TO_SIDS both conversion failed for %d: uidErr=%v gidErr=%v", xid.id, uidErr, gidErr)
				sids = append(sids, "-")
				continue
			}
			if uidErr == nil {
				sids = append(sids, uidSID)
			}
			if gidErr == nil && gidSID != uidSID {
				sids = append(sids, gidSID)
			}
		}
	}

	return &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
		ExtraData:     formatXIDsToSIDsExtraData(sids),
	}, nil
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
	if len(token) < 2 {
		return xidToken{}, false
	}
	kind := token[0]
	if kind >= 'a' && kind <= 'z' {
		kind = kind - 'a' + 'A'
	}
	if kind != 'U' && kind != 'G' && kind != 'B' {
		return xidToken{}, false
	}

	for i := 1; i < len(token); i++ {
		if token[i] < '0' || token[i] > '9' {
			return xidToken{}, false
		}
	}

	v, err := strconv.ParseUint(token[1:], 10, 32)
	if err != nil {
		return xidToken{}, false
	}

	return xidToken{kind: kind, id: uint32(v)}, true
}

// handleAllocateUid allocates a new UID from the ID pool.
// This is typically used when creating new users dynamically.
// For now, we return an error as dynamic UID allocation is not supported.
func (h *Handler) handleAllocateUid(_ *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	logging.Infof("UID allocation requested (not supported)")

	return &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_ERROR,
		StructVersion: 2,
	}, fmt.Errorf("dynamic UID allocation not supported")
}

// handleAllocateGid allocates a new GID from the ID pool.
// This is typically used when creating new groups dynamically.
// For now, we return an error as dynamic GID allocation is not supported.
func (h *Handler) handleAllocateGid(_ *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	logging.Infof("GID allocation requested (not supported)")

	return &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_ERROR,
		StructVersion: 2,
	}, fmt.Errorf("dynamic GID allocation not supported")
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
		if payload != "" {
			tokens := strings.FieldsFunc(payload, func(r rune) bool {
				return r == '\n' || r == ',' || r == ' ' || r == '\t' || r == '\r'
			})
			for _, token := range tokens {
				v, err := strconv.ParseUint(strings.TrimSpace(token), 10, 32)
				if err != nil {
					continue
				}
				appendRID(uint32(v))
			}
		}
	}

	if rid := binary.LittleEndian.Uint32(req.Data[:4]); rid != 0 {
		appendRID(rid)
	}

	return rids
}

func (h *Handler) lookupRIDsDomainName() string {
	if name, err := h.getNetbiosName(); err == nil && strings.TrimSpace(name) != "" {
		return strings.TrimSpace(name)
	}
	if h.config != nil {
		if name := strings.TrimSpace(h.config.Domain.NetbiosName); name != "" {
			return name
		}
		if !h.config.Domain.NameAuto {
			if name := strings.TrimSpace(h.domain); name != "" {
				return name
			}
		}
	}
	return strings.TrimSpace(h.domain)
}

func (h *Handler) handleLookupRIDsCompat(req *protocol.WinbinddRequest, ridList []uint32) (*protocol.WinbinddResponse, error) {
	domainSID := strings.TrimSpace(protocol.ExtractString(req.Agent[40:]))
	if len(req.CommandData) >= 256 {
		domainSID = strings.TrimSpace(protocol.ExtractString(req.CommandData[:256]))
	}
	if domainSID == "" {
		if sid, err := h.getDomainSID(); err == nil {
			domainSID = strings.TrimSpace(sid)
		} else if h.queries != nil {
			return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, err
		}
	}
	if domainSID == "" {
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, fmt.Errorf("lookuprids missing domain SID")
	}

	var extra bytes.Buffer
	resolved := 0
	for _, rid := range ridList {
		targetSID := fmt.Sprintf("%s-%d", domainSID, rid)
		name, accountType, err := h.lookupSID(targetSID)
		if h.queries != nil && err != nil && !isNotFoundLookupError(err) {
			return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, err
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
	if resolved == 0 {
		if h.queries != nil {
			return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2},
				&identityquery.Error{Code: identityquery.NotFound, Cause: ldapattr.ErrIdentityNotFound}
		}
		logging.Infof("LOOKUPRIDS cmd23 found no accounts for domain SID %s", domainSID)
		return getLookupRIDsNotFoundResponse(), nil
	}
	extra.WriteByte(0)

	resp := &protocol.WinbinddResponse{Result: protocol.WINBINDD_OK, StructVersion: 2}
	if domainName := h.lookupRIDsDomainName(); domainName != "" {
		protocol.SetString(resp.Data[:], domainName)
	}
	if h.queries == nil {
		copy(resp.Data[3992:4000], lookupRIDsCompatDataTail[:])
	}
	resp.ExtraData = extra.Bytes()

	logging.Infof("LOOKUPRIDS cmd23 resolved %d entries for domain SID %s", resolved, domainSID)
	return resp, nil
}

func getLookupRIDsNotFoundResponse() *protocol.WinbinddResponse {
	// Samba cmd23 not-found traces carry a synthetic machine-account row in
	// extra_data: "8 (null)\n\x00".
	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_ERROR,
		StructVersion: 2,
		ExtraData:     []byte("8 (null)\n\x00"),
	}
	copy(resp.Data[3992:4000], lookupRIDsCompatNotFoundDataTail[:])
	return resp
}
