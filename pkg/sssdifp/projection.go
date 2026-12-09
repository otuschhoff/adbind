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
		return boundedProperties(map[string]dbus.Variant{propValue: value})
	case string, uint32, dbus.ObjectPath, []dbus.ObjectPath:
		return boundedProperties(map[string]dbus.Variant{propValue: dbus.MakeVariant(value)})
	default:
		return projectionError(identityquery.InvalidMapping)
	}
}

const (
	projectionPropOverhead = 64
	projectionPathOverhead = 16
)

func boundedProperties(values map[string]dbus.Variant) error {
	size := 0
	for name, variant := range values {
		size += len(name) + projectionPropOverhead
		switch value := variant.Value().(type) {
		case string:
			if err := validateProjectionText(value); err != nil {
				return err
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
			var err error
			size, err = boundedPathListSize(value, size)
			if err != nil {
				return err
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

func validateProjectionText(value string) error {
	if !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
		return projectionError(identityquery.InvalidMapping)
	}
	if len(value) > MaxText {
		return projectionError(identityquery.TooLarge)
	}
	return nil
}

func boundedPathListSize(paths []dbus.ObjectPath, size int) (int, error) {
	if len(paths) > MaxMembers {
		return 0, projectionError(identityquery.TooLarge)
	}
	for _, path := range paths {
		if !validPublicPath(path) {
			return 0, projectionError(identityquery.InvalidMapping)
		}
		size += len(path) + projectionPathOverhead
		if size > MaxProjectionBytes {
			return 0, projectionError(identityquery.TooLarge)
		}
	}
	return size, nil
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
		case propName:
			value = user.Username + "@" + user.Domain
		case propUIDNumber:
			value = user.UID
		case propGIDNumber:
			value = user.GID
		case "gecos":
			value = user.Gecos
		case "homeDirectory":
			value = user.HomeDirectory
		case "loginShell":
			value = user.Shell
		case kindDomain:
			value = domainPath(user.Domain)
		case "domainname":
			value = user.Domain
		case propGroups:
			paths, err := userGroupPaths(ctx, s, user.Username+"@"+user.Domain)
			if err != nil {
				return nil, err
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

func userGroupPaths(ctx context.Context, s *identityquery.Service, name string) ([]dbus.ObjectPath, error) {
	membership, err := s.GroupsBounded(ctx, name, MaxMembers)
	if err != nil {
		return nil, fmt.Errorf("resolve InfoPipe user memberships: %w", err)
	}
	ids := append([]uint32{membership.Primary}, membership.Supplementary...)
	if len(ids) > MaxMembers {
		return nil, projectionError(identityquery.TooLarge)
	}
	paths := make([]dbus.ObjectPath, 0, len(ids))
	size := len(propGroups) + projectionPropOverhead
	for _, gid := range ids {
		group, err := s.GroupIdentityByGID(ctx, gid)
		if err != nil {
			return nil, fmt.Errorf("resolve InfoPipe membership group: %w", err)
		}
		path := groupPath(group.Domain, group.GID)
		size += len(path) + projectionPathOverhead
		if size > MaxProjectionBytes {
			return nil, projectionError(identityquery.TooLarge)
		}
		paths = append(paths, path)
	}
	return paths, nil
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
		case propName:
			value = group.Name + "@" + group.Domain
		case propGIDNumber:
			value = group.GID
		case propUsers:
			paths, err := groupUserPaths(ctx, s, id)
			if err != nil {
				return nil, err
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

func groupUserPaths(ctx context.Context, s *identityquery.Service, id uint32) ([]dbus.ObjectPath, error) {
	full, err := s.GroupByGIDBounded(ctx, id, MaxMembers)
	if err != nil {
		return nil, fmt.Errorf("resolve InfoPipe group memberships: %w", err)
	}
	if len(full.Members) > MaxMembers {
		return nil, projectionError(identityquery.TooLarge)
	}
	paths := make([]dbus.ObjectPath, 0, len(full.Members))
	size := len(propUsers) + projectionPropOverhead
	for _, member := range full.Members {
		user, err := s.UserByName(ctx, member)
		if err != nil {
			return nil, fmt.Errorf("resolve InfoPipe member user: %w", err)
		}
		path := userPath(user.Domain, user.UID)
		size += len(path) + projectionPathOverhead
		if size > MaxProjectionBytes {
			return nil, projectionError(identityquery.TooLarge)
		}
		paths = append(paths, path)
	}
	return paths, nil
}
