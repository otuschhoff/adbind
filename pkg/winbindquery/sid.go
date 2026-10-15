package winbindquery

import (
	"context"
	"encoding/binary"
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
		strings.ContainsRune(string(extra[:len(extra)-1]), 0) {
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

func appendNativeLine(builder *strings.Builder, line string) error {
	if !utf8.ValidString(line) || strings.ContainsAny(line, "\x00\r\n") {
		return queryError(identityquery.InvalidMapping, "invalid native batch result")
	}
	if len(line) > protocol.NativeWinbindMaxExtra-builder.Len()-2 {
		return queryError(identityquery.TooLarge, "native batch response exceeds profile limit")
	}
	builder.WriteString(line)
	builder.WriteByte('\n')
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
	case "LOOKUPNAME":
		return lookupName(ctx, service, request)
	case "LOOKUPSID":
		sid, err := requestSID(request)
		if err != nil {
			return nil, nil, err
		}
		name, kind, info, err := resolveNativeSID(ctx, service, sid)
		if err != nil {
			return nil, nil, err
		}
		if err := checkDomain(ctx, service, request.Domain, info.DNSName); err != nil {
			return nil, nil, err
		}
		return nativeLookupSID(info.NetbiosName, name, kind)
	case "GETUSERSIDS", "GETUSERDOMGROUPS":
		sid, err := requestSID(request)
		if err != nil {
			return nil, nil, err
		}
		if request.Domain != "" {
			account, err := service.LookupSID(ctx, sid)
			if err != nil {
				return nil, nil, err
			}
			if err := checkDomain(ctx, service, request.Domain, account.Domain); err != nil {
				return nil, nil, err
			}
		}
		kind := identityquery.TokenSIDs
		if command == "GETUSERDOMGROUPS" {
			kind = identityquery.DomainGroupSIDs
		}
		sids, err := service.SIDs(ctx, sid, kind)
		if err != nil {
			return nil, nil, err
		}
		var builder strings.Builder
		for _, sid := range sids {
			if err := appendNativeLine(&builder, sid); err != nil {
				return nil, nil, err
			}
		}
		data := make([]byte, 4)
		binary.LittleEndian.PutUint32(data, uint32(len(sids)))
		return data, append([]byte(builder.String()), 0), nil
	default:
		return nativeSIDBatch(ctx, service, command, request)
	}
}

func resolveNativeSID(ctx context.Context, service *identityquery.Service, sid string) (string, uint32, identityquery.DomainInfo, error) {
	info, err := service.DomainBySID(ctx, sid)
	if err == nil {
		return "", sidTypeDomain, info, nil
	}
	if identityquery.CodeOf(err) != identityquery.NotFound {
		return "", 0, identityquery.DomainInfo{}, err
	}
	account, err := service.LookupSID(ctx, sid)
	if err != nil {
		return "", 0, identityquery.DomainInfo{}, err
	}
	info, err = service.DomainInfo(ctx, account.Domain)
	return account.Name, uint32(account.Kind), info, err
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
		info, err := service.DomainInfo(ctx, selector)
		if err != nil {
			return nil, nil, err
		}
		if err := checkDomain(ctx, service, request.Domain, info.DNSName); err != nil {
			return nil, nil, err
		}
	}
	var sid string
	var kind uint32
	if name == "" {
		info, err := service.DomainInfo(ctx, selector)
		if err != nil {
			return nil, nil, err
		}
		sid, kind = info.SID, sidTypeDomain
	} else {
		if selector != "" {
			name, err = service.QualifiedName(selector, name)
			if err != nil {
				return nil, nil, err
			}
		}
		account, err := service.LookupName(ctx, name)
		if err != nil {
			return nil, nil, err
		}
		sid, kind = account.SID, uint32(account.Kind)
	}
	data := make([]byte, fstringSize+4)
	if err := putString(data[:fstringSize], sid); err != nil {
		return nil, nil, err
	}
	binary.LittleEndian.PutUint32(data[fstringSize:], kind)
	return data, nil, nil
}

func nativeSIDBatch(ctx context.Context, service *identityquery.Service, command string, request *protocol.NativeWinbindRequest) ([]byte, []byte, error) {
	lines, err := nativeLines(request.Extra)
	if err != nil {
		return nil, nil, err
	}
	if request.Domain != "" {
		if _, err := service.DomainInfo(ctx, request.Domain); err != nil {
			return nil, nil, err
		}
	}
	if command == "LOOKUPSIDS" || command == "LOOKUPRIDS" {
		return lookupBatch(ctx, service, command, request, lines)
	}
	var builder strings.Builder
	for _, token := range lines {
		result := ""
		switch command {
		case "XIDS_TO_SIDS":
			if len(token) < 2 || token[0] != 'U' && token[0] != 'G' {
				return nil, nil, queryError(identityquery.InvalidRequest, "invalid typed native Unix ID")
			}
			value, err := nativeNumber(token[1:])
			if err != nil {
				return nil, nil, err
			}
			kind := identityquery.User
			if token[0] == 'G' {
				kind = identityquery.Group
			}
			result, err = service.UnixIDToSID(ctx, identityquery.UnixID{Value: value, Kind: kind})
			if identityquery.CodeOf(err) == identityquery.NotFound {
				result, err = "-", nil
			}
			if err != nil {
				return nil, nil, err
			}
			if result != "-" && request.Domain != "" {
				account, err := service.LookupSID(ctx, result)
				if err != nil {
					return nil, nil, err
				}
				if err := checkDomain(ctx, service, request.Domain, account.Domain); err != nil {
					return nil, nil, err
				}
			}
		case "SIDS_TO_XIDS":
			sid, err := ldapattr.CanonicalSID(token)
			if err != nil {
				return nil, nil, &identityquery.Error{Code: identityquery.InvalidRequest, Cause: err}
			}
			account, err := service.LookupSID(ctx, sid)
			if identityquery.CodeOf(err) == identityquery.NotFound {
				break
			}
			if err != nil {
				return nil, nil, err
			}
			if err := checkDomain(ctx, service, request.Domain, account.Domain); err != nil {
				return nil, nil, err
			}
			id, err := service.SIDToUnixID(ctx, sid, account.Kind)
			if err != nil {
				return nil, nil, err
			}
			prefix := "U"
			if id.Kind == identityquery.Group {
				prefix = "G"
			}
			result = prefix + strconv.FormatUint(uint64(id.Value), 10)
		default:
			return nil, nil, queryError(identityquery.Unsupported, "unsupported native SID batch")
		}
		if err := appendNativeLine(&builder, result); err != nil {
			return nil, nil, err
		}
	}
	return nil, append([]byte(builder.String()), 0), nil
}

func lookupBatch(ctx context.Context, service *identityquery.Service, command string, request *protocol.NativeWinbindRequest, lines []string) ([]byte, []byte, error) {
	var domains []identityquery.DomainInfo
	domainIndexes := make(map[string]int)
	var rows strings.Builder
	var ridDomain identityquery.DomainInfo
	if command == "LOOKUPRIDS" {
		sid, err := requestSID(request)
		if err != nil {
			return nil, nil, err
		}
		ridDomain, err = service.DomainBySID(ctx, sid)
		if err != nil {
			return nil, nil, err
		}
		if err := checkDomain(ctx, service, request.Domain, ridDomain.DNSName); err != nil {
			return nil, nil, err
		}
	}
	for _, token := range lines {
		sid := token
		if command == "LOOKUPRIDS" {
			rid, err := nativeNumber(token)
			if err != nil {
				return nil, nil, err
			}
			sid = ridDomain.SID + "-" + strconv.FormatUint(uint64(rid), 10)
		}
		canonical, err := ldapattr.CanonicalSID(sid)
		if err != nil {
			return nil, nil, &identityquery.Error{Code: identityquery.InvalidRequest, Cause: err}
		}
		name, kind, info, err := resolveNativeSID(ctx, service, canonical)
		if identityquery.CodeOf(err) == identityquery.NotFound {
			name, kind = "", sidTypeUnknown
			info, err = service.DomainBySID(ctx, canonical[:strings.LastIndexByte(canonical, '-')])
		}
		if err != nil {
			return nil, nil, err
		}
		if err := checkDomain(ctx, service, request.Domain, info.DNSName); err != nil {
			return nil, nil, err
		}
		index, exists := domainIndexes[info.SID]
		if !exists {
			index = len(domains)
			domainIndexes[info.SID] = index
			domains = append(domains, info)
		}
		row := strconv.FormatUint(uint64(kind), 10) + " " + name
		if command == "LOOKUPSIDS" {
			row = strconv.Itoa(index) + " " + row
		}
		if err := appendNativeLine(&rows, row); err != nil {
			return nil, nil, err
		}
	}
	if command == "LOOKUPRIDS" {
		data := make([]byte, fstringSize)
		if err := putString(data, ridDomain.NetbiosName); err != nil {
			return nil, nil, err
		}
		return data, append([]byte(rows.String()), 0), nil
	}
	var builder strings.Builder
	if err := appendNativeLine(&builder, strconv.Itoa(len(domains))); err != nil {
		return nil, nil, err
	}
	for _, info := range domains {
		if err := appendNativeLine(&builder, info.SID+" "+info.NetbiosName); err != nil {
			return nil, nil, err
		}
	}
	if err := appendNativeLine(&builder, strconv.Itoa(len(lines))); err != nil {
		return nil, nil, err
	}
	if builder.Len()+rows.Len()+1 > protocol.NativeWinbindMaxExtra {
		return nil, nil, queryError(identityquery.TooLarge, "native SID lookup batch exceeds profile limit")
	}
	builder.WriteString(rows.String())
	return nil, append([]byte(builder.String()), 0), nil
}
