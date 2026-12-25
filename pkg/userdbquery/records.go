package userdbquery

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func canonicalName(name, domain string) string { return name + "@" + domain }

func publicName(name string) bool {
	before, after, found := strings.Cut(name, "@")
	return found && before != "" && after != "" && !strings.Contains(after, "@") &&
		strings.TrimSpace(name) == name && !strings.ContainsAny(name, ":/\\") && protocol.UserDBValidText(name)
}

var errRecordNotOwned = queryError(identityquery.NotFound, "userdb record is not owned")

func absence() error { return errRecordNotOwned }

func normalizedPath(value string) bool {
	if value == "" || strings.Contains(value, "//") {
		return false
	}
	for component := range strings.SplitSeq(value, "/") {
		if component == "." || component == ".." {
			return false
		}
	}
	return true
}

func user(ctx context.Context, service *identityquery.Service, name string, id *uint32) (*ldapattr.UserInfo, error) {
	var byName, byID *ldapattr.UserInfo
	var nameErr, idErr error
	switch {
	case publicName(name):
		byName, nameErr = service.UserByName(ctx, name)
		if nameErr == nil && (byName == nil || canonicalName(byName.Username, byName.Domain) != name) {
			byName, nameErr = nil, absence()
		}
	case name != "":
		nameErr = absence()
	}
	if id != nil {
		if *id == 0 {
			idErr = absence()
		} else {
			byID, idErr = service.UserByUID(ctx, *id)
		}
	}
	if err := recordSelectorError("userName", nameErr, idErr); err != nil {
		return nil, err
	}
	switch {
	case (byName != nil || byID != nil) && userSelectorsConflict(name, id, byName, byID):
		return nil, queryError(identityquery.Ambiguous, "userdb user selectors conflict")
	case byName != nil:
		return byName, nil
	case byID != nil:
		return byID, nil
	}
	return nil, absence()
}

func userSelectorsConflict(name string, id *uint32, byName, byID *ldapattr.UserInfo) bool {
	return name != "" && id != nil && (byName == nil || byID == nil || byName.UID != byID.UID)
}

func group(ctx context.Context, service *identityquery.Service, name string, id *uint32) (*ldapattr.GroupInfo, error) {
	var byName, byID *ldapattr.GroupInfo
	var nameErr, idErr error
	switch {
	case publicName(name):
		byName, nameErr = service.NativeGroupByName(ctx, name)
		if nameErr == nil && (byName == nil || canonicalName(byName.Name, byName.Domain) != name) {
			byName, nameErr = nil, absence()
		}
	case name != "":
		nameErr = absence()
	}
	if id != nil {
		if *id == 0 {
			idErr = absence()
		} else {
			byID, idErr = service.NativeGroupByGID(ctx, *id)
		}
	}
	if err := recordSelectorError("groupName", nameErr, idErr); err != nil {
		return nil, err
	}
	switch {
	case (byName != nil || byID != nil) && groupSelectorsConflict(name, id, byName, byID):
		return nil, queryError(identityquery.Ambiguous, "userdb group selectors conflict")
	case byName != nil:
		return byName, nil
	case byID != nil:
		return byID, nil
	}
	return nil, absence()
}

func groupSelectorsConflict(name string, id *uint32, byName, byID *ldapattr.GroupInfo) bool {
	return name != "" && id != nil && (byName == nil || byID == nil || byName.GID != byID.GID)
}

func recordSelectorError(parameter string, errs ...error) error {
	for _, err := range errs {
		if err == nil || identityquery.CodeOf(err) == identityquery.NotFound {
			continue
		}
		if identityquery.CodeOf(err) == identityquery.InvalidRequest {
			return invalidParameter(parameter)
		}
		return err
	}
	return nil
}

func userRecord(info *ldapattr.UserInfo, provider string) (json.RawMessage, error) {
	if info == nil {
		return nil, queryError(identityquery.Unavailable, "userdb user record is nil")
	}
	name := canonicalName(info.Username, info.Domain)
	if !publicName(name) {
		return nil, queryError(identityquery.InvalidMapping, "invalid userdb user name")
	}
	for _, text := range []string{info.Gecos, info.HomeDirectory, info.Shell} {
		if !protocol.UserDBValidText(text) {
			return nil, queryError(identityquery.InvalidMapping, "invalid userdb public user field")
		}
	}
	if strings.Contains(info.Gecos, ":") || !strings.HasPrefix(info.HomeDirectory, "/") || strings.Contains(info.HomeDirectory, ":") ||
		!normalizedPath(info.HomeDirectory) || !normalizedPath(info.Shell) {
		return nil, queryError(identityquery.InvalidMapping, "userdb cannot faithfully represent public POSIX fields")
	}
	record := struct {
		UserName      string `json:"userName"`
		UID           uint32 `json:"uid"`
		GID           uint32 `json:"gid"`
		RealName      string `json:"realName"`
		HomeDirectory string `json:"homeDirectory"`
		Shell         string `json:"shell"`
		Service       string `json:"service"`
	}{name, info.UID, info.GID, info.Gecos, info.HomeDirectory, info.Shell, provider}
	data, err := json.Marshal(struct {
		Record     any  `json:"record"`
		Incomplete bool `json:"incomplete"`
	}{record, false})
	if err != nil {
		return data, fmt.Errorf("encode userdb user record: %w", err)
	}
	return data, nil
}

func groupRecord(ctx context.Context, service *identityquery.Service, info *ldapattr.GroupInfo, provider string) (json.RawMessage, error) {
	if info == nil {
		return nil, queryError(identityquery.Unavailable, "userdb group record is nil")
	}
	name := canonicalName(info.Name, info.Domain)
	if !publicName(name) {
		return nil, queryError(identityquery.InvalidMapping, "invalid userdb group name")
	}
	if len(info.Members) > identityquery.EnumerationMaxRecords {
		return nil, queryError(identityquery.TooLarge, "userdb group member count exceeds budget")
	}
	record := struct {
		GroupName string   `json:"groupName"`
		GID       uint32   `json:"gid"`
		Members   []string `json:"members"`
		Service   string   `json:"service"`
	}{name, info.GID, make([]string, 0, len(info.Members)), provider}
	base, err := json.Marshal(struct {
		Record     any  `json:"record"`
		Incomplete bool `json:"incomplete"`
	}{record, false})
	if err != nil {
		return nil, fmt.Errorf("measure userdb group record: %w", err)
	}
	size := len(base)
	for _, member := range info.Members {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("userdb group member lookup canceled: %w", err)
		}
		value, encodedLen, err := resolveGroupMemberName(ctx, service, member)
		if err != nil {
			return nil, err
		}
		if len(record.Members) != 0 {
			encodedLen++
		}
		if encodedLen > protocol.UserDBMaxResponse-size {
			return nil, queryError(identityquery.TooLarge, "userdb group JSON exceeds response budget")
		}
		size += encodedLen
		record.Members = append(record.Members, value)
	}
	data, encodeErr := json.Marshal(struct {
		Record     any  `json:"record"`
		Incomplete bool `json:"incomplete"`
	}{record, false})
	if encodeErr != nil {
		return data, fmt.Errorf("encode userdb group record: %w", encodeErr)
	}
	return data, nil
}

func resolveGroupMemberName(ctx context.Context, service *identityquery.Service, member string) (string, int, error) {
	entry, err := service.UserByName(ctx, member)
	if err != nil {
		return "", 0, fmt.Errorf("resolve userdb group member: %w", err)
	}
	if entry == nil {
		return "", 0, queryError(identityquery.Unavailable, "userdb group member record is nil")
	}
	value := canonicalName(entry.Username, entry.Domain)
	if !publicName(value) {
		return "", 0, queryError(identityquery.InvalidMapping, "invalid userdb group member name")
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", 0, fmt.Errorf("encode userdb group member: %w", err)
	}
	return value, len(encoded), nil
}

func (r *Responder) records(ctx context.Context, service *identityquery.Service, method string, selected selectors) ([]json.RawMessage, error) {
	if method == methodGetMemberships {
		return membershipRecords(ctx, service, selected)
	}
	if selected.name == "" && selected.id == nil {
		return r.enumerate(ctx, service, method)
	}
	var record json.RawMessage
	var err error
	if method == methodGetUserRecord {
		var info *ldapattr.UserInfo
		info, err = user(ctx, service, selected.name, selected.id)
		if err == nil {
			record, err = userRecord(info, r.options.Service)
		}
	} else {
		var info *ldapattr.GroupInfo
		info, err = group(ctx, service, selected.name, selected.id)
		if err == nil {
			record, err = groupRecord(ctx, service, info, r.options.Service)
		}
	}
	if err != nil {
		return nil, err
	}
	return []json.RawMessage{record}, nil
}

func membershipRecords(ctx context.Context, service *identityquery.Service, selected selectors) ([]json.RawMessage, error) {
	for _, name := range []string{selected.name, selected.group} {
		if name != "" && !publicName(name) {
			return nil, absence()
		}
	}
	if selected.name != "" {
		if _, err := user(ctx, service, selected.name, nil); err != nil {
			return nil, err
		}
	}
	if selected.group != "" {
		if _, err := group(ctx, service, selected.group, nil); err != nil {
			return nil, err
		}
	}
	pairs, err := service.Memberships(ctx, selected.name, selected.group)
	if err != nil {
		return nil, fmt.Errorf("look up userdb memberships: %w", err)
	}
	return encodeMembershipRecords(pairs)
}

func encodeMembershipRecords(pairs []identityquery.MembershipPair) ([]json.RawMessage, error) {
	result := make([]json.RawMessage, 0, len(pairs))
	size := 0
	for _, pair := range pairs {
		if !publicName(pair.UserName) || !publicName(pair.GroupName) {
			return nil, queryError(identityquery.InvalidMapping, "invalid userdb membership name")
		}
		record, err := json.Marshal(struct {
			UserName  string `json:"userName"`
			GroupName string `json:"groupName"`
		}{pair.UserName, pair.GroupName})
		if err != nil {
			return nil, fmt.Errorf("encode userdb membership record: %w", err)
		}
		if len(record) > protocol.UserDBMaxResponse-size {
			return nil, queryError(identityquery.TooLarge, "userdb memberships exceed response budget")
		}
		size += len(record)
		result = append(result, record)
	}
	return result, nil
}

func (r *Responder) enumerate(ctx context.Context, service *identityquery.Service, method string) ([]json.RawMessage, error) {
	var encoder identityquery.EnumerationEncoder
	if method == methodGetUserRecord {
		encoder.User = func(_ context.Context, info *ldapattr.UserInfo) (identityquery.EnumerationRecord, error) {
			record, err := userRecord(info, r.options.Service)
			return identityquery.EnumerationRecord{Data: record}, err
		}
	} else {
		encoder.Group = func(ctx context.Context, info *ldapattr.GroupInfo) (identityquery.EnumerationRecord, error) {
			record, err := groupRecord(ctx, service, info, r.options.Service)
			return identityquery.EnumerationRecord{Data: record}, err
		}
	}
	lease, err := service.Enumerate(ctx, encoder)
	if err != nil {
		return nil, fmt.Errorf("open userdb record enumeration: %w", err)
	}
	defer lease.Close()
	rows, err := lease.Page(ctx, service, identityquery.EnumerationMaxRecords, protocol.UserDBMaxResponse)
	if identityquery.CodeOf(err) == identityquery.EnumerationEnd {
		return nil, nil
	}
	if err != nil {
		if identityquery.CodeOf(err) == identityquery.NotFound {
			err = queryError(identityquery.Unavailable, "userdb enumeration checkpoint disappeared")
		}
		return nil, err
	}
	result := make([]json.RawMessage, len(rows))
	for i, row := range rows {
		result[i] = row.Data
	}
	return result, nil
}
