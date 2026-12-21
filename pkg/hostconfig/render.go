package hostconfig

import (
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
)

// Policy selects the host integrations and paths managed by adbind.
type Policy struct {
	Resolver         bool   `yaml:"resolver"`
	Kerberos         bool   `yaml:"kerberos"`
	SSH              bool   `yaml:"ssh"`
	StateDir         string `yaml:"state_dir"`
	ResolverPath     string `yaml:"resolver_path"`
	KerberosInclude  string `yaml:"kerberos_include"`
	SSHClientInclude string `yaml:"ssh_client_include"`
	SSHServerInclude string `yaml:"ssh_server_include"`
}

// Enabled reports whether at least one host integration is selected.
func (policy Policy) Enabled() bool { return policy.Resolver || policy.Kerberos || policy.SSH }

// WithDefaults fills unset host paths with platform defaults.
func (policy Policy) WithDefaults() Policy {
	if hostPlatformError() != nil {
		return policy
	}
	defaults := []struct {
		value    *string
		fallback string
	}{
		{&policy.StateDir, "/var/lib/adbind/host-config"},
		{&policy.ResolverPath, "/etc/resolv.conf"},
		{&policy.KerberosInclude, "/etc/krb5.conf.d/adbind.conf"},
		{&policy.SSHClientInclude, "/etc/ssh/ssh_config.d/50-adbind.conf"},
		{&policy.SSHServerInclude, "/etc/ssh/sshd_config.d/50-adbind.conf"},
	}
	for _, setting := range defaults {
		if *setting.value == "" {
			*setting.value = setting.fallback
		}
	}
	return policy
}

// Validate checks that enabled host paths are distinct, absolute, and clean.
func (policy Policy) Validate() error {
	if !policy.Enabled() {
		return nil
	}
	if err := hostPlatformError(); err != nil {
		return err
	}
	policy = policy.WithDefaults()
	seen := make(map[string]bool)
	for _, path := range []string{policy.StateDir, policy.ResolverPath, policy.KerberosInclude, policy.SSHClientInclude, policy.SSHServerInclude} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\x00\r\n") || seen[path] {
			return errors.New("host integration requires distinct absolute clean paths")
		}
		seen[path] = true
	}
	return nil
}

// RenderInput supplies discovery state and baseline content for host configuration rendering.
type RenderInput struct {
	Domain           string
	TrustedDomains   []string
	ResolverBaseline []byte
	DNSReady         bool
	KerberosReady    bool
}

// Render builds the bounded host file changes required by policy and the supplied discovery state.
func Render(policy Policy, input RenderInput) ([]Change, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	if !policy.Enabled() {
		return nil, nil
	}
	policy = policy.WithDefaults()
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(input.Domain)), ".")
	if !validDomain(domain) || len(input.TrustedDomains) > 64 || len(input.ResolverBaseline) > maxFileBytes {
		return nil, errors.New("invalid bounded host render input")
	}
	domains, err := renderDomains(domain, input.TrustedDomains)
	if err != nil {
		return nil, err
	}
	var changes []Change
	if policy.Resolver {
		content, err := renderResolver(input, domains)
		if err != nil {
			return nil, err
		}
		changes = append(changes, Change{Path: policy.ResolverPath, Content: content, Mode: 0o644})
	}
	if policy.Kerberos {
		if !input.KerberosReady {
			return nil, errors.New("host Kerberos integration requires UDP and TCP readiness")
		}
		changes = append(changes, Change{
			Path: policy.KerberosInclude, Content: renderKerberos(domain, domains), Mode: 0o644, Exclusive: true,
		})
	}
	if policy.SSH {
		if !input.KerberosReady {
			return nil, errors.New("SSH host integration requires Kerberos readiness")
		}
		changes = append(changes,
			Change{Path: policy.SSHClientInclude, Content: []byte("# Managed by adbind\nHost *\n GSSAPIAuthentication yes\n GSSAPIDelegateCredentials no\n"), Mode: 0o644, Exclusive: true},
			Change{Path: policy.SSHServerInclude, Content: []byte("# Managed by adbind\nGSSAPIAuthentication yes\nGSSAPICleanupCredentials yes\n"), Mode: 0o644, Exclusive: true})
	}
	return changes, nil
}

func renderDomains(domain string, trustedDomains []string) ([]string, error) {
	domains := make([]string, 1, 1+len(trustedDomains))
	domains[0] = domain
	seen := make(map[string]bool, 1+len(trustedDomains))
	seen[domain] = true
	trusted := slices.Clone(trustedDomains)
	slices.Sort(trusted)
	for _, raw := range trusted {
		normalized := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if !validDomain(normalized) {
			return nil, errors.New("invalid trusted realm")
		}
		if !seen[normalized] {
			seen[normalized] = true
			domains = append(domains, normalized)
		}
	}
	return domains, nil
}

func renderResolver(input RenderInput, domains []string) ([]byte, error) {
	if !input.DNSReady {
		return nil, errors.New("resolver host integration requires UDP and TCP readiness")
	}
	bootstrap := false
	var preserved []string
	for line := range strings.SplitSeq(string(input.ResolverBaseline), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && (fields[0] == "search" || fields[0] == "domain") {
			continue
		}
		if len(fields) >= 2 && fields[0] == "nameserver" {
			address, err := netip.ParseAddr(fields[1])
			if err != nil || address.IsLoopback() || address.IsUnspecified() {
				continue
			}
			bootstrap = true
		}
		preserved = append(preserved, line)
	}
	if !bootstrap {
		return nil, errors.New("resolver integration requires an administrator-owned non-loopback bootstrap nameserver")
	}
	const header = "# Managed by adbind; original retained in private ownership journal\nnameserver 127.0.0.1\nsearch "
	return []byte(header + strings.Join(domains, " ") + "\n" + strings.Join(preserved, "\n")), nil
}

func renderKerberos(domain string, domains []string) []byte {
	var content strings.Builder
	content.WriteString("# Managed by adbind\n[libdefaults]\n default_realm = ")
	content.WriteString(strings.ToUpper(domain))
	content.WriteString("\n dns_lookup_kdc = false\n rdns = false\n[realms]\n")
	for _, realm := range domains {
		content.WriteString(" " + strings.ToUpper(realm) + " = {\n  kdc = 127.0.0.1\n }\n")
	}
	content.WriteString("[domain_realm]\n")
	for _, realm := range domains {
		upper := strings.ToUpper(realm)
		content.WriteString(" ." + realm + " = " + upper + "\n " + realm + " = " + upper + "\n")
	}
	return []byte(content.String())
}

func validDomain(domain string) bool {
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}
	for label := range strings.SplitSeq(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if character != '-' && (character < 'a' || character > 'z') && (character < '0' || character > '9') {
				return false
			}
		}
	}
	return true
}
