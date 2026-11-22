package sssdifp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/godbus/dbus/v5"

	"github.com/otuschhoff/adbind/pkg/identityquery"
)

// Limits on membership list length, aggregate projection size, and text bytes.
const (
	MaxMembers         = 4096
	MaxProjectionBytes = 64 << 10
	MaxText            = 16 << 10
)

var (
	userFields   = []string{"name", "uidNumber", "gidNumber", "gecos", "homeDirectory", "loginShell", "groups", "domain", "domainname"}
	groupFields  = []string{"name", "gidNumber", "users"}
	domainFields = []string{"name"}
)

func projectionError(code identityquery.Code) error {
	return &identityquery.Error{Code: code, Cause: errors.New("InfoPipe public projection is unavailable or exceeds its contract")}
}

func boundedReply(values []any) error {
	if len(values) != 1 {
		return projectionError(identityquery.InvalidMapping)
	}
	switch value := values[0].(type) {
	case map[string]dbus.Variant:
		return boundedProperties(value)
	case dbus.Variant:
		return boundedProperties(map[string]dbus.Variant{"value": value})
	case string, uint32, dbus.ObjectPath, []dbus.ObjectPath:
		return boundedProperties(map[string]dbus.Variant{"value": dbus.MakeVariant(value)})
	default:
		return projectionError(identityquery.InvalidMapping)
	}
}

func boundedProperties(values map[string]dbus.Variant) error {
	size := 0
	for name, variant := range values {
		size += len(name) + 64
		switch value := variant.Value().(type) {
		case string:
			if !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
				return projectionError(identityquery.InvalidMapping)
			}
			if len(value) > MaxText {
				return projectionError(identityquery.TooLarge)
			}
			size += len(value)
		case uint32:
			size += 4
		case dbus.ObjectPath:
			if !validPublicPath(value) {
				return projectionError(identityquery.InvalidMapping)
			}
			size += len(value)
		case []dbus.ObjectPath:
			if len(value) > MaxMembers {
				return projectionError(identityquery.TooLarge)
			}
			for _, path := range value {
				if !validPublicPath(path) {
					return projectionError(identityquery.InvalidMapping)
				}
				size += len(path) + 16
				if size > MaxProjectionBytes {
					return projectionError(identityquery.TooLarge)
				}
			}
		default:
			return projectionError(identityquery.InvalidMapping)
		}
		if size > MaxProjectionBytes {
			return projectionError(identityquery.TooLarge)
		}
	}
	return nil
}

func validPublicPath(path dbus.ObjectPath) bool {
	if !path.IsValid() || len(path) > maxPathBytes {
		return false
	}
	_, err := parseObject(path)
	return err == nil
}

func userProperties(ctx context.Context, s *identityquery.Service, domain string, id uint32, fields []string) (map[string]dbus.Variant, error) {
	user, err := s.UserByUID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("resolve InfoPipe user properties: %w", err)
	}
	if !strings.EqualFold(user.Domain, domain) {
		return nil, projectionError(identityquery.NotFound)
	}
	result := make(map[string]dbus.Variant, len(fields))
	for _, field := range fields {
		var value any
		switch field {
		case "name":
			value = user.Username + "@" + user.Domain
		case "uidNumber":
			value = user.UID
		case "gidNumber":
			value = user.GID
		case "gecos":
			value = user.Gecos
		case "homeDirectory":
			value = user.HomeDirectory
		case "loginShell":
			value = user.Shell
		case "domain":
			value = domainPath(user.Domain)
		case "domainname":
			value = user.Domain
		case "groups":
			membership, e := s.GroupsBounded(ctx, user.Username+"@"+user.Domain, MaxMembers)
			if e != nil {
				return nil, fmt.Errorf("resolve InfoPipe user memberships: %w", e)
			}
			ids := append([]uint32{membership.Primary}, membership.Supplementary...)
			if len(ids) > MaxMembers {
				return nil, projectionError(identityquery.TooLarge)
			}
			paths := make([]dbus.ObjectPath, 0, len(ids))
			size := len("groups") + 64
			for _, gid := range ids {
				group, e := s.GroupIdentityByGID(ctx, gid)
				if e != nil {
					return nil, fmt.Errorf("resolve InfoPipe membership group: %w", e)
				}
				path := groupPath(group.Domain, group.GID)
				size += len(path) + 16
				if size > MaxProjectionBytes {
					return nil, projectionError(identityquery.TooLarge)
				}
				paths = append(paths, path)
			}
			value = paths
		default:
			return nil, dbusError("UnknownProperty", "property is outside the public InfoPipe allowlist")
		}
		result[field] = dbus.MakeVariant(value)
	}
	if err := boundedProperties(result); err != nil {
		return nil, err
	}
	return result, nil
}

func groupProperties(ctx context.Context, s *identityquery.Service, domain string, id uint32, fields []string) (map[string]dbus.Variant, error) {
	group, err := s.GroupIdentityByGID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("resolve InfoPipe group properties: %w", err)
	}
	if !strings.EqualFold(group.Domain, domain) {
		return nil, projectionError(identityquery.NotFound)
	}
	result := make(map[string]dbus.Variant, len(fields))
	for _, field := range fields {
		var value any
		switch field {
		case "name":
			value = group.Name + "@" + group.Domain
		case "gidNumber":
			value = group.GID
		case "users":
			full, e := s.GroupByGIDBounded(ctx, id, MaxMembers)
			if e != nil {
				return nil, fmt.Errorf("resolve InfoPipe group memberships: %w", e)
			}
			if len(full.Members) > MaxMembers {
				return nil, projectionError(identityquery.TooLarge)
			}
			paths := make([]dbus.ObjectPath, 0, len(full.Members))
			size := len("users") + 64
			for _, member := range full.Members {
				user, e := s.UserByName(ctx, member)
				if e != nil {
					return nil, fmt.Errorf("resolve InfoPipe member user: %w", e)
				}
				path := userPath(user.Domain, user.UID)
				size += len(path) + 16
				if size > MaxProjectionBytes {
					return nil, projectionError(identityquery.TooLarge)
				}
				paths = append(paths, path)
			}
			value = paths
		default:
			return nil, dbusError("UnknownProperty", "property is outside the public InfoPipe allowlist")
		}
		result[field] = dbus.MakeVariant(value)
	}
	if err := boundedProperties(result); err != nil {
		return nil, err
	}
	return result, nil
}
