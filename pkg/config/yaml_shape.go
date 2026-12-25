package config

import (
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

const maxYAMLDepth = 64

func validatePlanYAML(body []byte, c *Config) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return errors.New("invalid configuration YAML")
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return errors.New("configuration must be a YAML mapping")
	}
	strict := c.IsProxyProfile() || c.HasLinuxRuntimeOptions()
	profile := c.Profile()
	if strict && containsYAMLAliasOrMerge(&doc, 0) {
		return fmt.Errorf("%s configuration does not allow YAML aliases or merges", profile)
	}
	fields := doc.Content[0].Content
	useTLSConfigured := false
	for i := 0; i+1 < len(fields); i += 2 {
		explicitTLS, err := c.validatePlanYAMLField(fields[i].Value, fields[i+1], strict)
		if err != nil {
			return err
		}
		useTLSConfigured = useTLSConfigured || explicitTLS
	}
	if profile == WindowsProxyProfile && !useTLSConfigured {
		c.LDAP.UseTLS = defaultString(c.LDAP.Protection, "tls") != "gss_seal"
	}
	return nil
}

func containsYAMLAliasOrMerge(node *yaml.Node, depth int) bool {
	if node == nil {
		return false
	}
	if depth > maxYAMLDepth || node.Kind == yaml.AliasNode || node.Tag == "!!merge" {
		return true
	}
	for _, child := range node.Content {
		if containsYAMLAliasOrMerge(child, depth+1) {
			return true
		}
	}
	return false
}

func (c *Config) validatePlanYAMLField(key string, value *yaml.Node, strict bool) (bool, error) {
	switch key {
	case "socket_path", "protocol_version":
		if c.Profile() == LinuxWinbindProfile && !c.WinbindEnabled() {
			return false, fmt.Errorf("%s requires winbind.enabled: true", key)
		}
	case "logging":
		if c.Profile() == LinuxWinbindProfile && yamlMappingHasKey(value, "eventlog") {
			return false, errors.New("logging.eventlog is unsupported on Linux")
		}
	case "kerberos":
		if err := validateYAMLBackend(value); err != nil {
			return false, err
		}
	}
	if strict || alwaysValidateYAMLField(key) {
		if err := visitPlanYAML(value, key, 0); err != nil {
			return false, err
		}
	}
	if key == "ldap" {
		return validateYAMLTransport(value, c.IsProxyProfile())
	}
	return false, nil
}

func alwaysValidateYAMLField(key string) bool {
	switch key {
	case "runtime", "winbind", "identity_queries", "listeners", "ldap_proxy", "logging", "automount_sync":
		return true
	default:
		return false
	}
}

func yamlMappingHasKey(node *yaml.Node, key string) bool {
	if node == nil || node.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return true
		}
	}
	return false
}

func validateYAMLBackend(node *yaml.Node) error {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value != "credential_backend" {
			continue
		}
		if err := visitPlanYAML(node.Content[i+1], "kerberos.credential_backend", 0); err != nil {
			return err
		}
	}
	return nil
}

func validateYAMLTransport(node *yaml.Node, isProxy bool) (bool, error) {
	if node == nil {
		return false, errors.New("ldap must be a YAML mapping")
	}
	// Legacy LDAP alone permits a mapping alias before checking transport keys.
	if node.Kind == yaml.AliasNode && !isProxy && node.Alias != nil {
		node = node.Alias
	}
	if node.Kind != yaml.MappingNode {
		return false, errors.New("ldap must be a YAML mapping")
	}
	useTLSConfigured := false
	for i := 0; i+1 < len(node.Content); i += 2 {
		switch key := node.Content[i].Value; key {
		case "use_tls", "protection", "tls_revocation":
			if err := visitPlanYAML(node.Content[i+1], "ldap."+key, 0); err != nil {
				return false, err
			}
			useTLSConfigured = useTLSConfigured || key == "use_tls"
		}
	}
	return useTLSConfigured, nil
}

// Field-specific shape errors take precedence over generic checks and traversal.
func visitPlanYAML(node *yaml.Node, path string, depth int) error {
	if node == nil {
		return nil
	}
	if depth > maxYAMLDepth {
		return fmt.Errorf("%s exceeds maximum YAML nesting depth", path)
	}
	if err := validateYAMLFieldShape(node, path); err != nil {
		return err
	}
	if node.Tag == "!!null" || node.Kind == yaml.AliasNode {
		return fmt.Errorf("%s does not allow null values or aliases", path)
	}
	switch node.Kind {
	case yaml.MappingNode:
		return visitPlanYAMLMapping(node, path, depth+1)
	case yaml.SequenceNode:
		return visitPlanYAMLSequence(node, path, depth+1)
	case yaml.ScalarNode:
		return validateYAMLScalar(node, path)
	case yaml.DocumentNode, yaml.AliasNode:
		return nil
	default:
		return nil
	}
}

func visitPlanYAMLMapping(node *yaml.Node, path string, depth int) error {
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i]
		if strings.HasPrefix(path, "automount_sync") && key.Tag == "!!merge" {
			return fmt.Errorf("%s does not allow YAML merges", path)
		}
		if err := visitPlanYAML(node.Content[i+1], path+"."+key.Value, depth); err != nil {
			return err
		}
	}
	return nil
}

func visitPlanYAMLSequence(node *yaml.Node, path string, depth int) error {
	if path == "identity_queries.endpoints" || path == "identity_queries.wins.allowed_reverse_networks" || isYAMLUIDList(path) {
		path += "[]"
	}
	for _, item := range node.Content {
		if err := visitPlanYAML(item, path, depth); err != nil {
			return err
		}
	}
	return nil
}

func validateYAMLFieldShape(node *yaml.Node, path string) error {
	switch path {
	case "identity_queries", "identity_queries.ssh", "identity_queries.infopipe", "identity_queries.wins",
		"identity_queries.netgroups", "identity_queries.access", "identity_queries.access.ssh",
		"identity_queries.access.sudo", "identity_queries.access.infopipe", "automount_sync":
		return requireYAMLMapping(node, path)
	case "identity_queries.endpoints":
		if node.Kind != yaml.SequenceNode {
			return fmt.Errorf("%s must be a YAML sequence", path)
		}
	case "identity_queries.infopipe.profile", "identity_queries.wins.server",
		"identity_queries.netgroups.schema", "identity_queries.netgroups.base_dn":
		return requireYAMLString(node, path)
	case "identity_queries.wins.allowed_reverse_networks":
		return validateYAMLNetworkList(node, path)
	case "identity_queries.endpoints[].mode":
		if !isYAMLScalar(node, "!!str") {
			return errors.New("identity_queries endpoint mode requires a quoted octal string")
		}
	case "automount_sync.allowed_mount_roots", "automount_sync.allowed_fstypes":
		if node.Kind == yaml.SequenceNode {
			return nil
		}
		fallthrough
	case "automount_sync.base_dn", "automount_sync.schema", "automount_sync.master_map":
		if !isYAMLScalar(node, "!!str") {
			return fmt.Errorf("%s requires string values", path)
		}
	case "kerberos.credential_backend":
		if !isYAMLScalar(node, "!!str") || node.Value == "" {
			return errors.New("kerberos.credential_backend must be an explicit string: keytab or sspi")
		}
	default:
		return validateYAMLQueryShape(node, path)
	}
	return nil
}

func validateYAMLQueryShape(node *yaml.Node, path string) error {
	switch {
	case isYAMLUIDList(path):
		return validateYAMLUIDList(node, path)
	case strings.HasPrefix(path, "identity_queries."):
		return validateYAMLDatabaseShape(node, path)
	default:
		return nil
	}
}

//nolint:gochecknoglobals // Immutable YAML query-database path prefix table.
var yamlDatabaseBases = [...]string{
	"identity_queries.services", "identity_queries.hosts", "identity_queries.networks",
	"identity_queries.automount", "identity_queries.ssh.users", "identity_queries.ssh.hosts",
	"identity_queries.sudo", "identity_queries.subids", "identity_queries.certificates",
}

func validateYAMLDatabaseShape(node *yaml.Node, path string) error {
	for _, base := range yamlDatabaseBases {
		if path == base {
			return requireYAMLMapping(node, path)
		}
		if strings.HasPrefix(path, base+".") && hasYAMLDatabaseStringSuffix(path) {
			return requireYAMLString(node, path)
		}
	}
	return nil
}

func hasYAMLDatabaseStringSuffix(path string) bool {
	return strings.HasSuffix(path, ".schema") || strings.HasSuffix(path, ".base_dn") || strings.HasSuffix(path, ".master_map")
}

func requireYAMLMapping(node *yaml.Node, path string) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("%s must be a YAML mapping", path)
	}
	return nil
}

func requireYAMLString(node *yaml.Node, path string) error {
	if !isYAMLScalar(node, "!!str") {
		return fmt.Errorf("%s requires a string value", path)
	}
	return nil
}

func isYAMLScalar(node *yaml.Node, tag string) bool {
	return node.Kind == yaml.ScalarNode && node.Tag == tag
}

func isYAMLUIDList(path string) bool {
	return strings.HasPrefix(path, "identity_queries.access.") && strings.HasSuffix(path, ".allowed_uids")
}

func validateYAMLUIDList(node *yaml.Node, path string) error {
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("%s must be a YAML sequence", path)
	}
	for _, item := range node.Content {
		if !isYAMLScalar(item, "!!int") {
			return fmt.Errorf("%s requires integer UIDs", path)
		}
	}
	return nil
}

func validateYAMLNetworkList(node *yaml.Node, path string) error {
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("%s requires a sequence of IPv4 CIDR strings", path)
	}
	for _, item := range node.Content {
		if !isYAMLScalar(item, "!!str") {
			return fmt.Errorf("%s requires IPv4 CIDR strings", path)
		}
	}
	return nil
}

func validateYAMLScalar(node *yaml.Node, path string) error {
	if isYAMLBooleanField(path) && node.Tag != "!!bool" {
		return fmt.Errorf("%s must be a YAML boolean", path)
	}
	if node.Tag == "!!str" && node.Value == "" && !strings.HasSuffix(path, ".path") {
		return fmt.Errorf("%s cannot be explicitly empty", path)
	}
	return nil
}

func isYAMLBooleanField(path string) bool {
	return path == "ldap.use_tls" || strings.HasSuffix(path, ".enabled") || strings.HasSuffix(path, ".trusted_local") ||
		strings.HasSuffix(path, ".cache_enabled") || strings.HasSuffix(path, ".compress")
}
