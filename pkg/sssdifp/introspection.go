package sssdifp

import (
	"encoding/xml"
	"fmt"

	"github.com/godbus/dbus/v5/introspect"
)

func introspection(obj object) (string, error) {
	node := introspect.Node{Interfaces: []introspect.Interface{introspect.IntrospectData, {
		Name: properties,
		Methods: []introspect.Method{
			{Name: "Get", Args: []introspect.Arg{{Name: "interface", Type: "s", Direction: "in"}, {Name: "property", Type: "s", Direction: "in"}, {Name: "value", Type: "v", Direction: "out"}}},
			{Name: "GetAll", Args: []introspect.Arg{{Name: "interface", Type: "s", Direction: "in"}, {Name: "values", Type: "a{sv}", Direction: "out"}}},
			{Name: "Set", Args: []introspect.Arg{{Name: "interface", Type: "s", Direction: "in"}, {Name: "property", Type: "s", Direction: "in"}, {Name: "value", Type: "v", Direction: "in"}}},
		},
	}}}
	if name := ifaceFor(obj); name != "" {
		iface := introspect.Interface{Name: name}
		switch obj.kind {
		case "root":
			iface.Methods = []introspect.Method{{Name: "ListDomains", Args: []introspect.Arg{{Name: "domains", Type: "ao", Direction: "out"}}}, {Name: "FindDomainByName", Args: []introspect.Arg{{Name: "name", Type: "s", Direction: "in"}, {Name: "domain", Type: "o", Direction: "out"}}}}
			node.Children = []introspect.Node{{Name: "Users"}, {Name: "Groups"}, {Name: "Domains"}}
		case "Users", "Groups":
			iface.Methods = []introspect.Method{{Name: "FindByName", Args: []introspect.Arg{{Name: "name", Type: "s", Direction: "in"}, {Name: "result", Type: "o", Direction: "out"}}}, {Name: "FindByID", Args: []introspect.Arg{{Name: "id", Type: "u", Direction: "in"}, {Name: "result", Type: "o", Direction: "out"}}}}
		default:
			for _, field := range fieldsFor(obj) {
				kind := "s"
				switch field {
				case "uidNumber", "gidNumber":
					kind = "u"
				case "domain":
					kind = "o"
				case "groups", "users":
					kind = "ao"
				}
				iface.Properties = append(iface.Properties, introspect.Property{Name: field, Type: kind, Access: "read"})
			}
		}
		node.Interfaces = append(node.Interfaces, iface)
	}
	raw, err := xml.Marshal(node)
	if err != nil {
		return "", fmt.Errorf("encode InfoPipe introspection XML: %w", err)
	}
	return introspect.IntrospectDeclarationString + string(raw), nil
}
