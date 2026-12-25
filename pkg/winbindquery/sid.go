package winbindquery

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

const (
	maxBatchItems  = 4096
	sidTypeDomain  = 3
	sidTypeUnknown = 8
)

func nativeLines(extra []byte) ([]string, error) {
	if len(extra) == 0 || extra[len(extra)-1] != 0 || !utf8.Valid(extra) ||
		bytes.IndexByte(extra[:len(extra)-1], 0) >= 0 {
		return nil, queryError(identityquery.InvalidRequest, "invalid terminated native batch")
	}
	text := string(extra[:len(extra)-1])
	if text == "" {
		return nil, nil
	}
	if !strings.HasSuffix(text, "\n") {
		return nil, queryError(identityquery.InvalidRequest, "native batch requires newline-terminated elements")
	}
	if strings.Count(text, "\n") > maxBatchItems {
		return nil, queryError(identityquery.TooLarge, "native batch exceeds item limit")
	}
	lines := strings.Split(text[:len(text)-1], "\n")
	for _, line := range lines {
		if line == "" || strings.TrimSpace(line) != line {
			return nil, queryError(identityquery.InvalidRequest, "invalid native batch element")
		}
	}
	return lines, nil
}

func appendNativeLine(buf *bytes.Buffer, line string) error {
	if !utf8.ValidString(line) || strings.ContainsAny(line, "\x00\r\n") {
		return queryError(identityquery.InvalidMapping, "invalid native batch result")
	}
	if len(line) > protocol.NativeWinbindMaxExtra-buf.Len()-2 {
		return queryError(identityquery.TooLarge, "native batch response exceeds profile limit")
	}
	buf.WriteString(line)
	buf.WriteByte('\n')
	return nil
}

func nativeNumber(text string) (uint32, error) {
	if text == "" {
		return 0, queryError(identityquery.InvalidRequest, "empty native batch number")
	}
	for _, ch := range text {
		if ch < '0' || ch > '9' {
			return 0, queryError(identityquery.InvalidRequest, "invalid native batch number")
		}
	}
	value, err := strconv.ParseUint(text, 10, 32)
	if err != nil {
		return 0, &identityquery.Error{Code: identityquery.InvalidRequest, Cause: err}
	}
	return uint32(value), nil
}

func requestSID(request *protocol.NativeWinbindRequest) (string, error) {
	text, err := protocol.NativeWinbindString(request.Data[:fstringSize])
	if err != nil {
		return "", &identityquery.Error{Code: identityquery.InvalidRequest, Cause: err}
	}
	sid, err := ldapattr.CanonicalSID(text)
	if err != nil {
		return "", &identityquery.Error{Code: identityquery.InvalidRequest, Cause: err}
	}
	return sid, nil
}

func (r *Responder) sid(ctx context.Context, service *identityquery.Service, command string, request *protocol.NativeWinbindRequest) ([]byte, []byte, error) {
	switch command {
	case protocol.CmdNameLookupName:
		return lookupName(ctx, service, request)
	case protocol.CmdNameLookupSID:
		sid, err := requestSID(request)
		if err != nil {
			return nil, nil, err
		}
		name, kind, info, err := resolveNativeSID(ctx, service, sid)
		if err != nil {
			return nil, nil, err
		}
		if domainErr := checkDomain(ctx, service, request.Domain, info.DNSName); domainErr != nil {
			return nil, nil, domainErr
		}
		return nativeLookupSID(info.NetbiosName, name, kind)
	case protocol.CmdNameGetSIDAliases:
		return lookupAliasSIDs(ctx, service, request)
	case protocol.CmdNameGetUserSIDs, protocol.CmdNameGetUserDomGroups:
		return lookupUserSIDs(ctx, service, request, command == protocol.CmdNameGetUserDomGroups)
	default:
		return nativeSIDBatch(ctx, service, command, request)
	}
}

func lookupAliasSIDs(ctx context.Context, service *identityquery.Service, request *protocol.NativeWinbindRequest) ([]byte, []byte, error) {
	domainSID, err := requestSID(request)
	if err != nil {
		return nil, nil, err
	}
	var members []string
	if len(request.Extra) != 0 {
		members, err = nativeLines(request.Extra)
		if err != nil {
			return nil, nil, err
		}
	}
	info, err := service.DomainBySID(ctx, domainSID)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve alias domain: %w", err)
	}
	if domainErr := checkDomain(ctx, service, request.Domain, info.DNSName); domainErr != nil {
		return nil, nil, domainErr
	}
	sids, err := service.NativeAliasSIDs(ctx, domainSID, members)
	if err != nil {
		return nil, nil, fmt.Errorf("look up alias SIDs: %w", err)
	}
	return nativeSIDSetResponse(sids)
}

func lookupUserSIDs(ctx context.Context, service *identityquery.Service, request *protocol.NativeWinbindRequest, domainGroupsOnly bool) ([]byte, []byte, error) {
	sid, err := requestSID(request)
	if err != nil {
		return nil, nil, err
	}
	if request.Domain != "" {
		account, accountErr := service.LookupSID(ctx, sid)
		if accountErr != nil {
			return nil, nil, fmt.Errorf("resolve user SID for domain check: %w", accountErr)
		}
		if domainErr := checkDomain(ctx, service, request.Domain, account.Domain); domainErr != nil {
			return nil, nil, domainErr
		}
	}
	sids, err := service.NativeUserSIDs(ctx, sid, domainGroupsOnly)
	if err != nil {
		return nil, nil, fmt.Errorf("look up user group SIDs: %w", err)
	}
	return nativeSIDSetResponse(sids)
}

func nativeSIDSetResponse(sids []string) ([]byte, []byte, error) {
	var buf bytes.Buffer
	var count uint32
	for _, sid := range sids {
		if err := appendNativeLine(&buf, sid); err != nil {
			return nil, nil, err
		}
		count++ // appendNativeLine bounds the payload and adds at least one byte per SID.
	}
	data := make([]byte, winbindWordBytes)
	binary.LittleEndian.PutUint32(data, count)
	buf.WriteByte(0)
	return data, buf.Bytes(), nil
}

func resolveNativeSID(ctx context.Context, service *identityquery.Service, sid string) (string, uint32, identityquery.DomainInfo, error) {
	info, err := service.DomainBySID(ctx, sid)
	if err == nil {
		return "", sidTypeDomain, info, nil
	}
	if identityquery.CodeOf(err) != identityquery.NotFound {
		return "", 0, identityquery.DomainInfo{}, fmt.Errorf("resolve SID as a domain: %w", err)
	}
	account, err := service.LookupSID(ctx, sid)
	if err != nil {
		return "", 0, identityquery.DomainInfo{}, fmt.Errorf("resolve SID as an account: %w", err)
	}
	info, err = service.DomainInfo(ctx, account.Domain)
	if err != nil {
		return "", 0, identityquery.DomainInfo{}, fmt.Errorf("look up SID account domain: %w", err)
	}
	kind, err := service.NativeSIDNameType(ctx, account.SID)
	if err != nil {
		return account.Name, kind, info, fmt.Errorf("resolve winbind SID account type: %w", err)
	}
	return account.Name, kind, info, nil
}

func nativeLookupSID(domain, account string, kind uint32) ([]byte, []byte, error) {
	data := make([]byte, 2*fstringSize+4)
	if err := putString(data[:fstringSize], domain); err != nil {
		return nil, nil, err
	}
	if err := putString(data[fstringSize:2*fstringSize], account); err != nil {
		return nil, nil, err
	}
	binary.LittleEndian.PutUint32(data[2*fstringSize:], kind)
	return data, nil, nil
}

func lookupName(ctx context.Context, service *identityquery.Service, request *protocol.NativeWinbindRequest) ([]byte, []byte, error) {
	selector, err := protocol.NativeWinbindString(request.Data[:fstringSize])
	if err != nil {
		return nil, nil, &identityquery.Error{Code: identityquery.InvalidRequest, Cause: err}
	}
	name, err := protocol.NativeWinbindString(request.Data[fstringSize : 2*fstringSize])
	if err != nil {
		return nil, nil, &identityquery.Error{Code: identityquery.InvalidRequest, Cause: err}
	}
	if selector == "" {
		selector = request.Domain
	} else if request.Domain != "" {
		info, domainInfoErr := service.DomainInfo(ctx, selector)
		if domainInfoErr != nil {
			return nil, nil, fmt.Errorf("resolve name lookup domain selector: %w", domainInfoErr)
		}
		if domainErr := checkDomain(ctx, service, request.Domain, info.DNSName); domainErr != nil {
			return nil, nil, domainErr
		}
	}
	sid, kind, err := lookupNameSID(ctx, service, selector, name)
	if err != nil {
		return nil, nil, err
	}
	data := make([]byte, fstringSize+4)
	if err := putString(data[:fstringSize], sid); err != nil {
		return nil, nil, err
	}
	binary.LittleEndian.PutUint32(data[fstringSize:], kind)
	return data, nil, nil
}

func lookupNameSID(ctx context.Context, service *identityquery.Service, selector, name string) (string, uint32, error) {
	if name == "" {
		info, err := service.DomainInfo(ctx, selector)
		if err != nil {
			return "", 0, fmt.Errorf("look up domain SID: %w", err)
		}
		return info.SID, sidTypeDomain, nil
	}
	if selector != "" {
		qualified, err := service.QualifiedName(selector, name)
		if err != nil {
			return "", 0, fmt.Errorf("qualify account name: %w", err)
		}
		name = qualified
	}
	account, err := service.LookupName(ctx, name)
	if err != nil {
		return "", 0, fmt.Errorf("look up account SID by name: %w", err)
	}
	kind, err := service.NativeSIDNameType(ctx, account.SID)
	if err != nil {
		return "", 0, fmt.Errorf("determine account SID type: %w", err)
	}
	return account.SID, kind, nil
}

func nativeSIDBatch(ctx context.Context, service *identityquery.Service, command string, request *protocol.NativeWinbindRequest) ([]byte, []byte, error) {
	lines, err := nativeLines(request.Extra)
	if err != nil {
		return nil, nil, err
	}
	if request.Domain != "" {
		if _, domainErr := service.DomainInfo(ctx, request.Domain); domainErr != nil {
			return nil, nil, fmt.Errorf("validate SID batch domain: %w", domainErr)
		}
	}
	if command == protocol.CmdNameLookupSIDs || command == protocol.CmdNameLookupRIDs {
		return lookupBatch(ctx, service, command, request, lines)
	}
	results, err := mapNativeSIDBatch(ctx, service, command, lines)
	if err != nil {
		return nil, nil, err
	}
	if len(results) != len(lines) {
		return nil, nil, queryError(identityquery.Unavailable, "inconsistent native SID batch result count")
	}
	extra, err := encodeNativeSIDBatch(ctx, service, command, request.Domain, lines, results)
	return nil, extra, err
}

func encodeNativeSIDBatch(
	ctx context.Context,
	service *identityquery.Service,
	command string,
	domain string,
	lines []string,
	results []string,
) ([]byte, error) {
	var buf bytes.Buffer
	for i, result := range results {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("winbind SID batch encoding canceled: %w", err)
		}
		if result != "" && domain != "" {
			sid := result
			if command == protocol.CmdNameSIDsToXIDs {
				sid = lines[i]
			}
			if err := checkNativeSIDBatchDomain(ctx, service, domain, sid); err != nil {
				return nil, err
			}
		}
		if command == protocol.CmdNameXIDsToSIDs && result == "" {
			result = "-"
		}
		if err := appendNativeLine(&buf, result); err != nil {
			return nil, err
		}
	}
	buf.WriteByte(0)
	return buf.Bytes(), nil
}

func mapNativeSIDBatch(ctx context.Context, service *identityquery.Service, command string, lines []string) ([]string, error) {
	switch command {
	case protocol.CmdNameXIDsToSIDs:
		ids, err := parseNativeUnixIDs(lines)
		if err != nil {
			return nil, err
		}
		results, err := service.UnixIDsToSIDs(ctx, ids)
		if err != nil {
			return nil, fmt.Errorf("map Unix IDs to SIDs: %w", err)
		}
		return results, nil
	case protocol.CmdNameSIDsToXIDs:
		ids, err := service.SIDsToUnixIDs(ctx, lines)
		if err != nil {
			return nil, fmt.Errorf("map SIDs to Unix IDs: %w", err)
		}
		return formatNativeUnixIDs(ids), nil
	default:
		return nil, queryError(identityquery.Unsupported, "unsupported native SID batch")
	}
}

func parseNativeUnixIDs(lines []string) ([]identityquery.UnixID, error) {
	ids := make([]identityquery.UnixID, len(lines))
	for i, token := range lines {
		if len(token) < 2 || token[0] != 'U' && token[0] != 'G' {
			return nil, queryError(identityquery.InvalidRequest, "invalid typed native Unix ID")
		}
		value, err := nativeNumber(token[1:])
		if err != nil {
			return nil, err
		}
		kind := identityquery.User
		if token[0] == 'G' {
			kind = identityquery.Group
		}
		ids[i] = identityquery.UnixID{Value: value, Kind: kind}
	}
	return ids, nil
}

func formatNativeUnixIDs(ids []identityquery.UnixID) []string {
	results := make([]string, len(ids))
	for i, id := range ids {
		if id.Kind == 0 {
			continue
		}
		prefix := "U"
		if id.Kind == identityquery.Group {
			prefix = "G"
		}
		results[i] = prefix + strconv.FormatUint(uint64(id.Value), 10)
	}
	return results
}

func checkNativeSIDBatchDomain(ctx context.Context, service *identityquery.Service, domain, sid string) error {
	account, err := service.LookupSID(ctx, sid)
	if err != nil {
		return fmt.Errorf("resolve batch account domain: %w", err)
	}
	return checkDomain(ctx, service, domain, account.Domain)
}

func lookupBatch(ctx context.Context, service *identityquery.Service, command string, request *protocol.NativeWinbindRequest, lines []string) ([]byte, []byte, error) {
	var domains []identityquery.DomainInfo
	domainIndexes := make(map[string]int)
	var rows bytes.Buffer
	var ridDomain identityquery.DomainInfo
	if command == protocol.CmdNameLookupRIDs {
		var err error
		ridDomain, err = nativeRIDLookupDomain(ctx, service, request)
		if err != nil {
			return nil, nil, err
		}
	}
	for _, token := range lines {
		if err := ctx.Err(); err != nil {
			return nil, nil, fmt.Errorf("winbind SID lookup batch canceled: %w", err)
		}
		row, info, err := nativeSIDLookupRow(ctx, service, request.Domain, command, token, ridDomain.SID)
		if err != nil {
			return nil, nil, err
		}
		index, exists := domainIndexes[info.SID]
		if !exists {
			index = len(domains)
			domainIndexes[info.SID] = index
			domains = append(domains, info)
		}
		if command == protocol.CmdNameLookupSIDs {
			row = strconv.Itoa(index) + " " + row
		}
		if err := appendNativeLine(&rows, row); err != nil {
			return nil, nil, err
		}
	}
	if command == protocol.CmdNameLookupRIDs {
		data := make([]byte, fstringSize)
		if err := putString(data, ridDomain.NetbiosName); err != nil {
			return nil, nil, err
		}
		rows.WriteByte(0)
		return data, rows.Bytes(), nil
	}
	extra, err := encodeNativeSIDLookup(domains, len(lines), &rows)
	return nil, extra, err
}

func nativeRIDLookupDomain(ctx context.Context, service *identityquery.Service, request *protocol.NativeWinbindRequest) (identityquery.DomainInfo, error) {
	sid, err := requestSID(request)
	if err != nil {
		return identityquery.DomainInfo{}, err
	}
	info, err := service.DomainBySID(ctx, sid)
	if err != nil {
		return identityquery.DomainInfo{}, fmt.Errorf("resolve RID lookup domain: %w", err)
	}
	if err := checkDomain(ctx, service, request.Domain, info.DNSName); err != nil {
		return identityquery.DomainInfo{}, err
	}
	return info, nil
}

func nativeSIDLookupRow(
	ctx context.Context,
	service *identityquery.Service,
	domain, command, token, ridDomainSID string,
) (string, identityquery.DomainInfo, error) {
	sid := token
	if command == protocol.CmdNameLookupRIDs {
		rid, err := nativeNumber(token)
		if err != nil {
			return "", identityquery.DomainInfo{}, err
		}
		sid = ridDomainSID + "-" + strconv.FormatUint(uint64(rid), 10)
	}
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return "", identityquery.DomainInfo{}, &identityquery.Error{Code: identityquery.InvalidRequest, Cause: err}
	}
	name, kind, info, err := resolveNativeSID(ctx, service, canonical)
	if identityquery.CodeOf(err) == identityquery.NotFound {
		name, kind = "", sidTypeUnknown
		info, err = service.DomainBySID(ctx, canonical[:strings.LastIndexByte(canonical, '-')])
	}
	if err != nil {
		return "", identityquery.DomainInfo{}, fmt.Errorf("resolve SID batch entry: %w", err)
	}
	if err := checkDomain(ctx, service, domain, info.DNSName); err != nil {
		return "", identityquery.DomainInfo{}, err
	}
	return strconv.FormatUint(uint64(kind), 10) + " " + name, info, nil
}

func encodeNativeSIDLookup(domains []identityquery.DomainInfo, count int, rows *bytes.Buffer) ([]byte, error) {
	var buf bytes.Buffer
	if err := appendNativeLine(&buf, strconv.Itoa(len(domains))); err != nil {
		return nil, err
	}
	for _, info := range domains {
		if err := appendNativeLine(&buf, info.SID+" "+info.NetbiosName); err != nil {
			return nil, err
		}
	}
	if err := appendNativeLine(&buf, strconv.Itoa(count)); err != nil {
		return nil, err
	}
	if buf.Len()+rows.Len()+1 > protocol.NativeWinbindMaxExtra {
		return nil, queryError(identityquery.TooLarge, "native SID lookup batch exceeds profile limit")
	}
	buf.Write(rows.Bytes())
	buf.WriteByte(0)
	return buf.Bytes(), nil
}
