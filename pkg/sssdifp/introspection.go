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
			{Name: methodGet, Args: []introspect.Arg{{Name: "interface", Type: "s", Direction: "in"}, {Name: "property", Type: "s", Direction: "in"}, {Name: propValue, Type: "v", Direction: "out"}}},
			{Name: methodGetAll, Args: []introspect.Arg{{Name: "interface", Type: "s", Direction: "in"}, {Name: "values", Type: "a{sv}", Direction: "out"}}},
			{Name: methodSet, Args: []introspect.Arg{{Name: "interface", Type: "s", Direction: "in"}, {Name: "property", Type: "s", Direction: "in"}, {Name: propValue, Type: "v", Direction: "in"}}},
		},
	}}}
	if name := ifaceFor(obj); name != "" {
		iface := introspect.Interface{Name: name}
		switch obj.kind {
		case kindRoot:
			iface.Methods = []introspect.Method{{Name: "ListDomains", Args: []introspect.Arg{{Name: "domains", Type: "ao", Direction: "out"}}}, {Name: "FindDomainByName", Args: []introspect.Arg{{Name: propName, Type: "s", Direction: "in"}, {Name: kindDomain, Type: "o", Direction: "out"}}}}
			node.Children = []introspect.Node{{Name: nodeUsers}, {Name: nodeGroups}, {Name: nodeDomains}}
		case nodeUsers, nodeGroups:
			iface.Methods = []introspect.Method{{Name: methodFindName, Args: []introspect.Arg{{Name: propName, Type: "s", Direction: "in"}, {Name: "result", Type: "o", Direction: "out"}}}, {Name: "FindByID", Args: []introspect.Arg{{Name: "id", Type: "u", Direction: "in"}, {Name: "result", Type: "o", Direction: "out"}}}}
		default:
			for _, field := range fieldsFor(obj) {
				kind := "s"
				switch field {
				case propUIDNumber, propGIDNumber:
					kind = "u"
				case kindDomain:
					kind = "o"
				case propGroups, propUsers:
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
