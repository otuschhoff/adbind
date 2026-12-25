package pki

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/syntax"
)

const (
	attrServicePrincipalName    = "servicePrincipalName"
	attrAdditionalDNSHostName   = "msDS-AdditionalDnsHostName"
	computerSAMAccountSuffix    = "$"
	maxDNSNameLength            = 253
	maxDNSLabelLength           = 63
	minMultiLabelFQDNComponents = 2
)

// ErrComputerNotFound is returned when an AD computer account cannot be found.
var ErrComputerNotFound = errors.New("AD computer account not found")

// ComputerSPNInfo holds the directory attributes used to derive allowed TLS
// DNS SANs for an Active Directory computer account.
type ComputerSPNInfo struct {
	DN                     string
	SAMAccountName         string
	DNSHostName            string
	AdditionalDNSHostNames []string
	ServicePrincipalNames  []string
	Enabled                bool
}

// SPNSANPolicy controls how hostnames are extracted and filtered from an AD
// computer object's dNSHostName and servicePrincipalName attributes.
type SPNSANPolicy struct {
	// AllowedDomains restricts derived DNS names to strict subdomains of at
	// least one configured DNS zone (for example, "corp.example.com").
	// Exact matches of a zone apex are always rejected.
	AllowedDomains []string
	// AllowedServiceClasses restricts which SPN service classes contribute
	// hostnames (for example, "HOST", "HTTP"). When empty, DefaultAllowedSPNServiceClasses()
	// is used.
	AllowedServiceClasses []string
	// IncludeAdditionalDNSHostNames controls whether msDS-AdditionalDnsHostName
	// values are included alongside dNSHostName and servicePrincipalName.
	IncludeAdditionalDNSHostNames bool
}

// DefaultAllowedSPNServiceClasses returns the default whitelist of hostname-bearing
// Kerberos SPN service classes eligible for TLS SAN derivation.
func DefaultAllowedSPNServiceClasses() []string {
	return []string{
		"HOST",
		"HTTP",
		"HTTPS",
		"WSMAN",
		"LDAP",
		"POSTGRES",
		"MSSQLSvc",
		"TERMSRV",
		"CIFS",
		"IMAP",
		"SMTP",
		"POP",
	}
}

// FetchComputerSPNInfo queries Active Directory for a computer account by
// sAMAccountName (with or without trailing "$") and decodes its dNSHostName,
// msDS-AdditionalDnsHostName, servicePrincipalName, and enabled status.
func FetchComputerSPNInfo(ctx context.Context, adCli *adclient.Client, samAccountName string) (ComputerSPNInfo, error) {
	if adCli == nil {
		return ComputerSPNInfo{}, errors.New("AD client is required")
	}
	root, err := directory.ReadRootDSE(ctx, adCli)
	if err != nil {
		return ComputerSPNInfo{}, fmt.Errorf("read RootDSE: %w", err)
	}
	if root.DefaultNamingContext == "" {
		return ComputerSPNInfo{}, errors.New("RootDSE missing defaultNamingContext")
	}
	return fetchComputerSPNInfoWithBaseDN(ctx, adCli, root.DefaultNamingContext, samAccountName)
}

func fetchComputerSPNInfoWithBaseDN(ctx context.Context, adCli *adclient.Client, baseDN, samAccountName string) (ComputerSPNInfo, error) {
	if adCli == nil {
		return ComputerSPNInfo{}, errors.New("AD client is required")
	}
	sam := normalizeComputerSAM(samAccountName)
	if sam == "" {
		return ComputerSPNInfo{}, errors.New("computer sAMAccountName is required")
	}

	filter := directory.FilterAnd(
		directory.FilterComputers(),
		directory.FilterEquals(schema.AttrSAMAccountName, sam),
	)
	entries, err := adCli.Query(ctx, adclient.SearchRequest{
		BaseDN:       baseDN,
		Scope:        adclient.ScopeWholeSubtree,
		DerefAliases: adclient.NeverDerefAliases,
		Filter:       filter,
		Attributes: []string{
			schema.AttrSAMAccountName,
			schema.AttrDNSHostName,
			attrAdditionalDNSHostName,
			attrServicePrincipalName,
			schema.AttrUserAccountControl,
		},
	})
	if err != nil {
		return ComputerSPNInfo{}, fmt.Errorf("query AD computer %q: %w", sam, err)
	}
	if len(entries) == 0 {
		return ComputerSPNInfo{}, fmt.Errorf("%w: %s", ErrComputerNotFound, sam)
	}
	if len(entries) > 1 {
		return ComputerSPNInfo{}, fmt.Errorf("ambiguous AD computer search for %q (%d matches)", sam, len(entries))
	}
	return decodeComputerSPNEntry(entries[0]), nil
}

// decodeComputerSPNEntry decodes AD computer attributes. Account Enabled
// fails closed (false) unless userAccountControl is present, parses cleanly,
// and does not have UACAccountDisable set.
func decodeComputerSPNEntry(entry adclient.Entry) ComputerSPNInfo {
	info := ComputerSPNInfo{
		DN: entry.DN,
	}
	for _, attr := range entry.Attributes {
		if len(attr.Values) == 0 {
			continue
		}
		switch {
		case strings.EqualFold(attr.Name, schema.AttrSAMAccountName):
			info.SAMAccountName = strings.TrimSpace(string(attr.Values[0]))
		case strings.EqualFold(attr.Name, schema.AttrDNSHostName):
			info.DNSHostName = strings.TrimSpace(string(attr.Values[0]))
		case strings.EqualFold(attr.Name, attrAdditionalDNSHostName):
			info.AdditionalDNSHostNames = appendNonEmptyStrings(info.AdditionalDNSHostNames, attr.Values)
		case strings.EqualFold(attr.Name, attrServicePrincipalName):
			info.ServicePrincipalNames = appendNonEmptyStrings(info.ServicePrincipalNames, attr.Values)
		case strings.EqualFold(attr.Name, schema.AttrUserAccountControl):
			if uac, err := strconv.ParseUint(strings.TrimSpace(string(attr.Values[0])), 10, 32); err == nil {
				info.Enabled = (uint32(uac) & syntax.UACAccountDisable) == 0
			}
		}
	}
	return info
}

func appendNonEmptyStrings(dst []string, vals [][]byte) []string {
	for _, v := range vals {
		if s := strings.TrimSpace(string(v)); s != "" {
			dst = append(dst, s)
		}
	}
	return dst
}

func normalizeComputerSAM(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.HasSuffix(s, computerSAMAccountSuffix) {
		s += computerSAMAccountSuffix
	}
	if s == computerSAMAccountSuffix {
		return ""
	}
	return s
}

// ParseRequesterComputerSAM parses an AD CS Request.RequesterName such as
// "CORP\\HOST01$" or "HOST01$@CORP.EXAMPLE.COM" and returns the domain/realm
// and computer sAMAccountName (ending in "$"). Returns ok=false for non-machine
// principals.
func ParseRequesterComputerSAM(requesterName string) (string, string, bool) {
	raw := strings.TrimSpace(requesterName)
	if raw == "" {
		return "", "", false
	}

	var domain, sam string
	if left, right, ok := strings.Cut(raw, `\`); ok {
		domain, sam = left, right
	} else if left, right, ok := strings.Cut(raw, "@"); ok {
		sam, domain = left, right
	} else {
		sam = raw
	}

	domain = strings.TrimSpace(domain)
	sam = strings.TrimSpace(sam)
	if len(sam) <= 1 || !strings.HasSuffix(sam, computerSAMAccountSuffix) {
		return "", "", false
	}
	if strings.ContainsAny(sam, `/\@ `) || strings.IndexFunc(sam, unicode.IsControl) >= 0 {
		return "", "", false
	}
	return domain, sam, true
}

// ParseSPNHost splits a Kerberos SPN of the form "<service>/<host>[:port][/instance]"
// and returns the service class and lowercased hostname (with port and trailing dot
// stripped). Returns ok=false if the SPN is malformed.
func ParseSPNHost(spn string) (string, string, bool) {
	s := strings.TrimSpace(spn)
	svc, rest, ok := strings.Cut(s, "/")
	if !ok || svc == "" || rest == "" {
		return "", "", false
	}
	hostPort, _, _ := strings.Cut(rest, "/")
	if hostPort == "" {
		return "", "", false
	}
	host := hostPort
	if h, _, splitErr := net.SplitHostPort(hostPort); splitErr == nil {
		host = h
	} else if h, portStr, hasColon := strings.Cut(hostPort, ":"); hasColon && portStr != "" {
		// Reject IPv6 literals or non-numeric ports.
		if _, portErr := strconv.Atoi(portStr); portErr != nil {
			return "", "", false
		}
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return "", "", false
	}
	return svc, host, true
}

// ExtractAllowedFQDNs derives the sorted, deduplicated list of allowed DNS SANs
// from an AD computer account under policy. Wildcards, IP literals, localhost,
// single-label names, bare zone apexes, and names outside policy.AllowedDomains
// are always excluded.
func ExtractAllowedFQDNs(info ComputerSPNInfo, policy SPNSANPolicy) []string {
	allowedServices := buildLowerSet(policy.AllowedServiceClasses)
	if len(allowedServices) == 0 {
		allowedServices = buildLowerSet(DefaultAllowedSPNServiceClasses())
	}
	allowedDomains := normalizeAllowedDomains(policy.AllowedDomains)

	seen := make(map[string]struct{}, len(info.ServicePrincipalNames)+len(info.AdditionalDNSHostNames)+1)
	var out []string

	tryAdd := func(candidate string) {
		name := normalizeValidFQDN(candidate, allowedDomains)
		if name == "" {
			return
		}
		if _, exists := seen[name]; exists {
			return
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}

	tryAdd(info.DNSHostName)
	if policy.IncludeAdditionalDNSHostNames {
		for _, extra := range info.AdditionalDNSHostNames {
			tryAdd(extra)
		}
	}
	for _, rawSPN := range info.ServicePrincipalNames {
		svc, host, ok := ParseSPNHost(rawSPN)
		if !ok {
			continue
		}
		if _, allowed := allowedServices[strings.ToLower(svc)]; !allowed {
			continue
		}
		tryAdd(host)
	}

	slices.Sort(out)
	return out
}

func buildLowerSet(items []string) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(items))
	for _, item := range items {
		if s := strings.ToLower(strings.TrimSpace(item)); s != "" {
			m[s] = struct{}{}
		}
	}
	return m
}

func normalizeAllowedDomains(domains []string) []string {
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		clean := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(d), "."), "."))
		if clean != "" {
			out = append(out, clean)
		}
	}
	return out
}

func normalizeFQDN(raw string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
}

// normalizeValidFQDN validates that candidate is a safe, multi-label DNS FQDN
// (no wildcards, no localhost, no IP literals, no bare zone apex) and falls
// strictly under at least one allowed domain when allowedDomains is non-empty.
func normalizeValidFQDN(candidate string, allowedDomains []string) string {
	name := normalizeFQDN(candidate)
	if !isSafeDNSFQDN(name) {
		return ""
	}
	if len(allowedDomains) == 0 {
		return name
	}
	for _, zone := range allowedDomains {
		// Strict subdomain only: "host.corp.example.com" matches "corp.example.com",
		// while bare apex "corp.example.com" is explicitly rejected.
		if strings.HasSuffix(name, "."+zone) {
			return name
		}
	}
	return ""
}

func isSafeDNSFQDN(name string) bool {
	if name == "" || len(name) > maxDNSNameLength {
		return false
	}
	if name == "localhost" || strings.HasSuffix(name, ".localhost") || strings.Contains(name, "*") {
		return false
	}
	labelCount := 0
	hasAlpha := false
	for rest := name; ; {
		label, after, more := strings.Cut(rest, ".")
		valid, labelAlpha := isValidDNSLabel(label)
		if !valid {
			return false
		}
		hasAlpha = hasAlpha || labelAlpha
		labelCount++
		if !more {
			break
		}
		rest = after
	}
	if labelCount < minMultiLabelFQDNComponents {
		return false
	}
	// IPv6 literals fail isValidDNSLabel above; only all-numeric/hyphen names
	// can be IPv4 literals, so skip ParseAddr (which allocates an error on
	// non-IP hostnames) when the name contains at least one ASCII letter.
	if !hasAlpha {
		if _, err := netip.ParseAddr(name); err == nil {
			return false
		}
	}
	return true
}

func isValidDNSLabel(label string) (bool, bool) {
	if len(label) == 0 || len(label) > maxDNSLabelLength {
		return false, false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false, false
	}
	hasAlpha := false
	for i := range len(label) {
		c := label[i]
		isAlpha := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' {
			return false, false
		}
		hasAlpha = hasAlpha || isAlpha
	}
	return true, hasAlpha
}
