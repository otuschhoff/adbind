package handlers

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func parseQueryXIDTokens(payload []byte) ([]xidToken, error) {
	tokens := strings.Split(strings.TrimSpace(strings.TrimRight(string(payload), "\x00")), "\n")
	result := make([]xidToken, 0, len(tokens))
	for _, token := range tokens {
		xid, ok := parseXIDToken(strings.TrimSpace(token))
		if !ok {
			return nil, &identityquery.Error{Code: identityquery.InvalidRequest, Cause: errors.New("invalid XID batch token")}
		}
		if err := ldapattr.ValidatePOSIXID(xid.id, "Unix ID"); err != nil {
			return nil, &identityquery.Error{Code: identityquery.InvalidRequest, Cause: err}
		}
		result = append(result, xid)
	}
	return result, nil
}

func (h *Handler) handleQuerySIDSet(req *protocol.WinbinddRequest, kind identityquery.SIDSetKind) (*protocol.WinbinddResponse, error) {
	target := strings.TrimSpace(protocol.ExtractString(req.Agent[40:]))
	if len(req.CommandData) >= 256 {
		target = strings.TrimSpace(protocol.ExtractString(req.CommandData[:256]))
	}
	if kind == identityquery.AliasSIDs && len(req.ExtraData) != 0 {
		target = strings.TrimSpace(strings.TrimRight(string(req.ExtraData), "\x00"))
	}
	if target == "" || isKnownWinbindClientTag(target) {
		target = strings.TrimSpace(protocol.ExtractString(req.Data[:]))
	}
	var account identityquery.Account
	var err error
	if strings.HasPrefix(target, "S-") {
		account, err = h.queries.LookupSID(h.readContext(), target)
	} else {
		account, err = h.queries.LookupName(h.readContext(), target)
	}
	if err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, fmt.Errorf("resolve account name for SID list: %w", err)
	}
	sids, err := h.queries.SIDs(h.readContext(), account.SID, kind)
	if err != nil {
		return &protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: protocol.WinbindResponseStructVersion}, fmt.Errorf("read account SID list: %w", err)
	}
	count, err := wireCount(len(sids))
	if err != nil {
		return nil, err
	}
	resp := &protocol.WinbinddResponse{Result: protocol.WinbindResultOK, StructVersion: protocol.WinbindResponseStructVersion}
	binary.LittleEndian.PutUint32(resp.Data[:4], count)
	resp.ExtraData = []byte(strings.Join(sids, "\n") + "\x00")
	return resp, nil
}
