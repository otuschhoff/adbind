package sssdifp

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/godbus/dbus/v5"

	"github.com/otuschhoff/adbind/pkg/identityquery"
)

func ifaceFor(obj object) string {
	switch obj.kind {
	case kindRoot:
		return Name
	case nodeUsers, nodeGroups:
		return Name + "." + obj.kind
	case kindUser:
		return Name + ".Users.User"
	case kindGroup:
		return Name + ".Groups.Group"
	case kindDomain:
		return Name + ".Domains"
	default:
		return ""
	}
}

//nolint:gochecknoglobals // Immutable read-only InfoPipe property allowlists per object kind.
var (
	userFields   = []string{propName, propUIDNumber, propGIDNumber, "gecos", "homeDirectory", "loginShell", propGroups, kindDomain, "domainname"}
	groupFields  = []string{propName, propGIDNumber, propUsers}
	domainFields = []string{propName}
)

func fieldsFor(obj object) []string {
	switch obj.kind {
	case kindUser:
		return userFields
	case kindGroup:
		return groupFields
	case kindDomain:
		return domainFields
	default:
		return nil
	}
}

func validName(name string) bool {
	return name != "" && len(name) <= maxNameBytes && strings.TrimSpace(name) == name && !strings.ContainsFunc(name, unicode.IsControl)
}

func signature(body []any, want string) error {
	if dbus.SignatureOf(body...).String() != want {
		return dbusError("InvalidArgs", "InfoPipe argument signature does not match the public method")
	}
	return nil
}

func (s *Service) query(ctx context.Context, fn func(context.Context, *identityquery.Service) ([]any, error)) ([]any, error) {
	var result []any
	invoked := false
	err := s.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		invoked = true
		if service == nil {
			return projectionError(identityquery.Unavailable)
		}
		if err := service.CheckCurrent(ctx); err != nil {
			return fmt.Errorf("check InfoPipe generation before query: %w", err)
		}
		err := service.Atomic(ctx, func(ctx context.Context) error {
			result = nil
			var err error
			result, err = fn(ctx, service)
			return err
		})
		if err == nil || identityquery.CodeOf(err) == identityquery.NotFound {
			if current := service.CheckCurrent(ctx); current != nil {
				return fmt.Errorf("check InfoPipe generation after query: %w", current)
			}
		}
		if err != nil {
			return fmt.Errorf("run atomic InfoPipe query: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("borrow InfoPipe query generation: %w", err)
	}
	if !invoked {
		return nil, projectionError(identityquery.Unavailable)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("InfoPipe query canceled: %w", err)
	}
	return result, nil
}

func (s *Service) dispatch(ctx context.Context, msg *dbus.Message) ([]any, error) {
	path, _ := msg.Headers[dbus.FieldPath].Value().(dbus.ObjectPath)
	obj, err := parseObject(path)
	if err != nil {
		return nil, err
	}
	iface, _ := msg.Headers[dbus.FieldInterface].Value().(string)
	method, _ := msg.Headers[dbus.FieldMember].Value().(string)
	switch iface {
	case introspectable:
		return s.introspect(ctx, obj, method, msg.Body)
	case properties:
		return s.propertyCall(ctx, obj, method, msg.Body)
	}
	if iface == "" || iface != ifaceFor(obj) {
		return nil, dbusError("UnknownInterface", "interface is outside the public InfoPipe allowlist")
	}
	switch {
	case obj.kind == kindRoot && method == "ListDomains":
		return s.listDomains(ctx, msg.Body)
	case obj.kind == kindRoot && method == "FindDomainByName":
		return s.findDomain(ctx, msg.Body)
	case (obj.kind == nodeUsers || obj.kind == nodeGroups) && (method == methodFindName || method == "FindByID"):
		return s.findAccount(ctx, obj.kind, method, msg.Body)
	default:
		return nil, dbusError("UnknownMethod", "method is outside the public InfoPipe allowlist")
	}
}

func (s *Service) introspect(ctx context.Context, obj object, method string, body []any) ([]any, error) {
	if method != "Introspect" {
		return nil, dbusError("UnknownMethod", "unknown InfoPipe introspection method")
	}
	if err := signature(body, ""); err != nil {
		return nil, err
	}
	switch obj.kind {
	case kindUser, kindGroup, kindDomain:
		if _, err := s.readProperties(ctx, obj, nil); err != nil {
			return nil, err
		}
	}
	xml, err := introspection(obj)
	if err != nil {
		return nil, err
	}
	return []any{xml}, nil
}

func (s *Service) listDomains(ctx context.Context, body []any) ([]any, error) {
	if err := signature(body, ""); err != nil {
		return nil, err
	}
	return s.query(ctx, func(ctx context.Context, service *identityquery.Service) ([]any, error) {
		names, err := service.DomainNames(ctx)
		if err != nil {
			return nil, fmt.Errorf("list InfoPipe domains: %w", err)
		}
		if len(names) > maxDomains {
			return nil, projectionError(identityquery.TooLarge)
		}
		paths := make([]dbus.ObjectPath, 0, len(names))
		for _, name := range names {
			paths = append(paths, domainPath(name))
		}
		if err := boundedProperties(map[string]dbus.Variant{"domains": dbus.MakeVariant(paths)}); err != nil {
			return nil, err
		}
		return []any{paths}, nil
	})
}

func (s *Service) findDomain(ctx context.Context, body []any) ([]any, error) {
	if err := signature(body, "s"); err != nil {
		return nil, err
	}
	name, ok := body[0].(string)
	if !ok || !validName(name) {
		return nil, dbusError("InvalidArgs", "invalid InfoPipe domain selector")
	}
	return s.query(ctx, func(ctx context.Context, service *identityquery.Service) ([]any, error) {
		domain, err := service.DomainName(ctx, name)
		if identityquery.CodeOf(err) == identityquery.InvalidRequest {
			return nil, &responseError{name: "sbus.Error.Errno", message: "domain is not configured"}
		}
		if err != nil {
			return nil, fmt.Errorf("resolve InfoPipe domain by name: %w", err)
		}
		return []any{domainPath(domain)}, nil
	})
}

func (s *Service) findAccount(ctx context.Context, kind, method string, body []any) ([]any, error) {
	if method == methodFindName {
		if err := signature(body, "s"); err != nil {
			return nil, err
		}
		name, ok := body[0].(string)
		if !ok || !validName(name) {
			return nil, dbusError("InvalidArgs", "invalid InfoPipe account name")
		}
		return s.query(ctx, func(ctx context.Context, service *identityquery.Service) ([]any, error) {
			return findAccountByName(ctx, service, kind, name)
		})
	}
	if err := signature(body, "u"); err != nil {
		return nil, err
	}
	id, ok := body[0].(uint32)
	if !ok {
		return nil, dbusError("InvalidArgs", "invalid InfoPipe account ID")
	}
	return s.query(ctx, func(ctx context.Context, service *identityquery.Service) ([]any, error) {
		return findAccountByID(ctx, service, kind, id)
	})
}

func findAccountByName(ctx context.Context, service *identityquery.Service, kind, name string) ([]any, error) {
	if kind == nodeUsers {
		u, err := service.UserByName(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("find InfoPipe user by name: %w", err)
		}
		return []any{userPath(u.Domain, u.UID)}, nil
	}
	g, err := service.GroupIdentityByName(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("find InfoPipe group by name: %w", err)
	}
	return []any{groupPath(g.Domain, g.GID)}, nil
}

func findAccountByID(ctx context.Context, service *identityquery.Service, kind string, id uint32) ([]any, error) {
	if kind == nodeUsers {
		u, err := service.UserByUID(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("find InfoPipe user by UID: %w", err)
		}
		return []any{userPath(u.Domain, u.UID)}, nil
	}
	g, err := service.GroupIdentityByGID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("find InfoPipe group by GID: %w", err)
	}
	return []any{groupPath(g.Domain, g.GID)}, nil
}

func (s *Service) propertyCall(ctx context.Context, obj object, method string, body []any) ([]any, error) {
	want := "ss"
	switch method {
	case methodGet:
	case methodGetAll:
		want = "s"
	case methodSet:
		want = "ssv"
	default:
		return nil, dbusError("UnknownMethod", "unknown InfoPipe property method")
	}
	if err := signature(body, want); err != nil {
		return nil, err
	}
	iface, ok := body[0].(string)
	if !ok {
		return nil, dbusError("InvalidArgs", "invalid InfoPipe property interface argument")
	}
	expectedIface := ifaceFor(obj)
	if expectedIface == "" || iface != expectedIface {
		return nil, dbusError("UnknownInterface", "property interface is outside the public InfoPipe allowlist")
	}
	fields := fieldsFor(obj)
	var field string
	if method != methodGetAll {
		field, ok = body[1].(string)
		if !ok {
			return nil, dbusError("InvalidArgs", "invalid InfoPipe property name argument")
		}
		if !slices.Contains(fields, field) {
			return nil, dbusError("UnknownProperty", "property is outside the public InfoPipe allowlist")
		}
		if method == methodSet {
			return nil, dbusError("PropertyReadOnly", "InfoPipe identity properties are read-only")
		}
		fields = []string{field}
	}
	values, err := s.readProperties(ctx, obj, fields)
	if err != nil {
		return nil, err
	}
	if method == methodGet {
		return []any{values[field]}, nil
	}
	return []any{values}, nil
}

func (s *Service) readProperties(ctx context.Context, obj object, fields []string) (map[string]dbus.Variant, error) {
	results, err := s.query(ctx, func(ctx context.Context, service *identityquery.Service) ([]any, error) {
		domain, err := resolvePropertyDomain(ctx, service, obj.domain)
		if err != nil {
			return nil, err
		}
		var values map[string]dbus.Variant
		switch obj.kind {
		case kindUser:
			values, err = userProperties(ctx, service, domain, obj.id, fields)
		case kindGroup:
			values, err = groupProperties(ctx, service, domain, obj.id, fields)
		case kindDomain:
			values = map[string]dbus.Variant{}
			for _, field := range fields {
				values[field] = dbus.MakeVariant(domain)
			}
		default:
			values = map[string]dbus.Variant{}
		}
		if err != nil {
			return nil, err
		}
		if err := boundedProperties(values); err != nil {
			return nil, err
		}
		return []any{values}, nil
	})
	if err != nil {
		return nil, err
	}
	if len(results) != 1 {
		return nil, projectionError(identityquery.Unavailable)
	}
	values, ok := results[0].(map[string]dbus.Variant)
	if !ok || values == nil {
		return nil, projectionError(identityquery.Unavailable)
	}
	return values, nil
}

func resolvePropertyDomain(ctx context.Context, service *identityquery.Service, domain string) (string, error) {
	if domain == "" {
		return "", nil
	}
	resolved, err := service.DomainName(ctx, domain)
	if identityquery.CodeOf(err) == identityquery.InvalidRequest {
		return "", &responseError{name: "sbus.Error.Errno", message: "domain is not configured"}
	}
	if err != nil {
		return "", fmt.Errorf("resolve InfoPipe property domain: %w", err)
	}
	return resolved, nil
}
