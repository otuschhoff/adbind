package dfs

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

const (
	dfsConfigRDNPrefix       = "CN=Dfs-Configuration,CN=System,"
	decimalBase              = 10
	uint32BitSize            = 32
	dfsVersion1              = 1
	dfsVersion2              = 2
	namespaceLookupSizeLimit = 2
	namespaceObjectFilter    = "(|(objectClass=" + schema.ObjectClassFTDfs + ")(objectClass=" + schema.ObjectClassMSDFSNamespaceV2 + "))"
)

// ConfigurationBaseDN validates domainBase as a non-root LDAP DN and returns
// the AD DFS configuration container DN: "CN=Dfs-Configuration,CN=System,<domainBase>".
func ConfigurationBaseDN(domainBase string) (string, error) {
	trimmed := strings.TrimSpace(domainBase)
	if _, err := adldap.ParseDN(trimmed); err != nil || trimmed == "" {
		return "", fmt.Errorf("%w: invalid domain base DN %q", ErrMalformed, domainBase)
	}
	return dfsConfigRDNPrefix + trimmed, nil
}

// NamespaceLDAPFilter returns the canonical LDAP filter matching AD DFS
// namespace and link objects (fTDfs, msDFS-NamespaceAnchor, msDFS-Namespacev2,
// and msDFS-Linkv2).
func NamespaceLDAPFilter() string {
	return "(|(objectClass=" + schema.ObjectClassFTDfs + ")" +
		"(objectClass=" + schema.ObjectClassMSDFSNamespaceAnchor + ")" +
		"(objectClass=" + schema.ObjectClassMSDFSNamespaceV2 + ")" +
		"(objectClass=" + schema.ObjectClassMSDFSLinkV2 + "))"
}

func namespaceLDAPAttributes() []string {
	return []string{
		schema.AttrObjectClass,
		schema.AttrCN,
		schema.AttrObjectGUID,
		schema.AttrRemoteServerName,
		schema.AttrMSDFSTargetListV2,
		schema.AttrMSDFSCommentV2,
		schema.AttrMSDFSTTL,
	}
}

func linkLDAPAttributes() []string {
	return []string{
		schema.AttrObjectClass,
		schema.AttrCN,
		schema.AttrObjectGUID,
		schema.AttrMSDFSLinkPathV2,
		schema.AttrMSDFSShortNameLinkPath,
		schema.AttrMSDFSTargetListV2,
		schema.AttrRemoteServerName,
		schema.AttrMSDFSCommentV2,
		schema.AttrMSDFSTTL,
	}
}

// DecodeNamespace projects a single fTDfs or msDFS-Namespacev2 LDAP entry into
// a [Namespace].
func DecodeNamespace(entry *adldap.Entry, domain string) (Namespace, error) {
	if entry == nil || strings.TrimSpace(entry.DN) == "" {
		return Namespace{}, fmt.Errorf("%w: DFS namespace entry with non-empty DN required", ErrMalformed)
	}
	name := entry.Text(schema.AttrCN)
	if name == "" {
		return Namespace{}, fmt.Errorf("%w: DFS namespace %s missing cn", ErrMalformed, entry.DN)
	}
	version := dfsVersion1
	for _, cls := range entry.Texts(schema.AttrObjectClass) {
		if strings.EqualFold(cls, schema.ObjectClassMSDFSNamespaceV2) {
			version = dfsVersion2
			break
		}
	}
	targets := extractTargetsFromEntry(entry)
	ttl, err := parseOptionalTTL(entry)
	if err != nil {
		return Namespace{}, err
	}
	cleanDomain := sanitizeDFSDomain(domain)
	var dfsPath string
	if cleanDomain != "" {
		dfsPath = `\\` + cleanDomain + `\` + name
	}
	var guid string
	if parsedGUID, ok := entry.GUID(); ok {
		guid = parsedGUID.String()
	}
	return Namespace{
		DN:              entry.DN,
		GUID:            guid,
		Name:            name,
		Domain:          cleanDomain,
		DFSPath:         dfsPath,
		Version:         version,
		Comment:         entry.Text(schema.AttrMSDFSCommentV2),
		TTLSeconds:      ttl,
		RootTargets:     targets,
		RootTargetPaths: targetPaths(targets),
	}, nil
}

// DecodeLink projects a single msDFS-Linkv2 LDAP entry into a [Link].
func DecodeLink(entry *adldap.Entry, domain string) (Link, error) {
	if entry == nil || strings.TrimSpace(entry.DN) == "" {
		return Link{}, fmt.Errorf("%w: DFS link entry with non-empty DN required", ErrMalformed)
	}
	namespace := NamespaceFromLinkDN(entry.DN)
	linkPath := entry.Text(schema.AttrMSDFSLinkPathV2)
	if linkPath == "" {
		linkPath = entry.Text(schema.AttrMSDFSShortNameLinkPath)
	}
	parts := SplitPath(linkPath)
	normalizedPath := strings.Join(parts, `\`)

	cleanDomain := sanitizeDFSDomain(domain)
	var dfsPath string
	if cleanDomain != "" && namespace != "" {
		dfsPath = `\\` + cleanDomain + `\` + namespace
		if normalizedPath != "" {
			dfsPath += `\` + normalizedPath
		}
	}
	targets := extractTargetsFromEntry(entry)
	ttl, err := parseOptionalTTL(entry)
	if err != nil {
		return Link{}, err
	}
	var guid string
	if parsedGUID, ok := entry.GUID(); ok {
		guid = parsedGUID.String()
	}
	return Link{
		DN:          entry.DN,
		GUID:        guid,
		Namespace:   namespace,
		LinkPath:    normalizedPath,
		DFSPath:     dfsPath,
		Comment:     entry.Text(schema.AttrMSDFSCommentV2),
		TTLSeconds:  ttl,
		Targets:     targets,
		TargetPaths: targetPaths(targets),
	}, nil
}

func sanitizeDFSDomain(domain string) string {
	trimmed := strings.Trim(strings.TrimSpace(domain), ".")
	if trimmed == "" || strings.ContainsAny(trimmed, `/\`) || strings.ContainsFunc(trimmed, unicode.IsControl) {
		return ""
	}
	return trimmed
}

func parseOptionalTTL(entry *adldap.Entry) (uint32, error) {
	rawTTL := entry.Text(schema.AttrMSDFSTTL)
	if rawTTL == "" {
		return 0, nil
	}
	parsed, err := strconv.ParseUint(strings.TrimSpace(rawTTL), decimalBase, uint32BitSize)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid %s %q: %w", ErrMalformed, schema.AttrMSDFSTTL, rawTTL, err)
	}
	return uint32(parsed), nil
}

func extractTargetsFromEntry(entry *adldap.Entry) []Target {
	var out []Target
	var seen map[string]struct{}
	for _, attrName := range [2]string{schema.AttrMSDFSTargetListV2, schema.AttrRemoteServerName} {
		for _, raw := range entry.AllBytes(attrName) {
			for _, t := range DecodeTargetList(raw) {
				appendUniqueTarget(&out, &seen, t)
			}
		}
	}
	return out
}

func targetPaths(targets []Target) []string {
	if len(targets) == 0 {
		return nil
	}
	out := make([]string, len(targets))
	for i, t := range targets {
		out[i] = t.Path
	}
	return out
}

// ListNamespaces lists all domain-based DFS namespaces (v1 fTDfs and v2
// msDFS-Namespacev2) under CN=Dfs-Configuration,CN=System,<domainBase>,
// sorted by name.
func ListNamespaces(ctx context.Context, q directory.Querier, domainBase, domain string) ([]Namespace, error) {
	if ctx == nil || q == nil {
		return nil, fmt.Errorf("%w: context and querier required", ErrMalformed)
	}
	baseDN, err := ConfigurationBaseDN(domainBase)
	if err != nil {
		return nil, err
	}
	entries, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       baseDN,
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		Filter:       namespaceObjectFilter,
		Attributes:   namespaceLDAPAttributes(),
	})
	if err != nil {
		return nil, fmt.Errorf("list DFS namespaces under %s: %w", baseDN, err)
	}
	out := make([]Namespace, 0, len(entries))
	for i := range entries {
		ns, decErr := DecodeNamespace(&entries[i], domain)
		if decErr != nil {
			return nil, decErr
		}
		out = append(out, ns)
	}
	slices.SortFunc(out, func(a, b Namespace) int {
		return compareFoldASCII(a.Name, b.Name)
	})
	return out, nil
}

// ListLinks lists all msDFS-Linkv2 objects under namespaceDN, sorted by linkPath.
func ListLinks(ctx context.Context, q directory.Querier, namespaceDN, domain string) ([]Link, error) {
	if ctx == nil || q == nil {
		return nil, fmt.Errorf("%w: context and querier required", ErrMalformed)
	}
	trimmedDN := strings.TrimSpace(namespaceDN)
	if _, err := adldap.ParseDN(trimmedDN); err != nil || trimmedDN == "" {
		return nil, fmt.Errorf("%w: invalid namespace DN %q", ErrMalformed, namespaceDN)
	}
	entries, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       trimmedDN,
		Scope:        adldap.ScopeSingleLevel,
		DerefAliases: adldap.NeverDerefAliases,
		Filter:       "(objectClass=" + schema.ObjectClassMSDFSLinkV2 + ")",
		Attributes:   linkLDAPAttributes(),
	})
	if err != nil {
		return nil, fmt.Errorf("list DFS links under %s: %w", trimmedDN, err)
	}
	out := make([]Link, 0, len(entries))
	for i := range entries {
		link, decErr := DecodeLink(&entries[i], domain)
		if decErr != nil {
			return nil, decErr
		}
		out = append(out, link)
	}
	slices.SortFunc(out, func(a, b Link) int {
		return compareFoldASCII(a.LinkPath, b.LinkPath)
	})
	return out, nil
}

func compareFoldASCII(a, b string) int {
	n := min(len(a), len(b))
	for i := range n {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return cmp.Compare(ca, cb)
		}
	}
	return cmp.Compare(len(a), len(b))
}

// GetNamespace fetches one DFS namespace by name along with all its v2 links.
func GetNamespace(ctx context.Context, q directory.Querier, domainBase, domain, name string) (Namespace, error) {
	if ctx == nil || q == nil {
		return Namespace{}, fmt.Errorf("%w: context and querier required", ErrMalformed)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return Namespace{}, fmt.Errorf("%w: namespace name required", ErrMalformed)
	}
	baseDN, err := ConfigurationBaseDN(domainBase)
	if err != nil {
		return Namespace{}, err
	}
	filter := fmt.Sprintf("(&%s(%s=%s))",
		namespaceObjectFilter,
		schema.AttrCN,
		adldap.EscapeFilter(name),
	)
	entries, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       baseDN,
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    namespaceLookupSizeLimit,
		Filter:       filter,
		Attributes:   namespaceLDAPAttributes(),
	})
	if err != nil {
		return Namespace{}, fmt.Errorf("get DFS namespace %q: %w", name, err)
	}
	if len(entries) == 0 {
		return Namespace{}, fmt.Errorf("get DFS namespace %q: %w", name, directory.ErrNotFound)
	}
	if len(entries) > 1 {
		return Namespace{}, fmt.Errorf("get DFS namespace %q: %w", name, directory.ErrAmbiguous)
	}
	ns, err := DecodeNamespace(&entries[0], domain)
	if err != nil {
		return Namespace{}, err
	}
	if ns.Version >= dfsVersion2 {
		links, linkErr := ListLinks(ctx, q, ns.DN, domain)
		if linkErr != nil {
			return Namespace{}, linkErr
		}
		ns.Links = links
	}
	return ns, nil
}

// SetLinkTargets replaces the msDFS-TargetListv2 attribute on linkDN with the
// encoded target list.
func SetLinkTargets(ctx context.Context, m directory.Mutator, linkDN string, targets []Target) error {
	if ctx == nil || m == nil {
		return fmt.Errorf("%w: context and mutator required", ErrMalformed)
	}
	encoded, err := EncodeTargetList(targets)
	if err != nil {
		return err
	}
	return replaceAttrBytes(ctx, m, linkDN, schema.AttrMSDFSTargetListV2, encoded)
}

// SetLinkComment replaces the msDFS-Commentv2 attribute on linkDN.
func SetLinkComment(ctx context.Context, m directory.Mutator, linkDN, comment string) error {
	if ctx == nil || m == nil {
		return fmt.Errorf("%w: context and mutator required", ErrMalformed)
	}
	if strings.ContainsRune(comment, 0) {
		return fmt.Errorf("%w: DFS link comment must not contain NUL", ErrMalformed)
	}
	return replaceAttrBytes(ctx, m, linkDN, schema.AttrMSDFSCommentV2, []byte(comment))
}

// SetLinkTTL replaces the msDFS-Ttlv2 attribute (referral TTL in seconds) on linkDN.
func SetLinkTTL(ctx context.Context, m directory.Mutator, linkDN string, ttlSeconds uint32) error {
	if ctx == nil || m == nil {
		return fmt.Errorf("%w: context and mutator required", ErrMalformed)
	}
	return replaceAttrBytes(ctx, m, linkDN, schema.AttrMSDFSTTL, []byte(strconv.FormatUint(uint64(ttlSeconds), decimalBase)))
}

// DeleteLink deletes an msDFS-Linkv2 object from Active Directory.
func DeleteLink(ctx context.Context, m directory.Mutator, linkDN string) error {
	if ctx == nil || m == nil {
		return fmt.Errorf("%w: context and mutator required", ErrMalformed)
	}
	dn := strings.TrimSpace(linkDN)
	if _, err := adldap.ParseDN(dn); err != nil || dn == "" {
		return fmt.Errorf("%w: invalid link DN %q", ErrMalformed, linkDN)
	}
	_, err := m.Mutate(ctx, adldap.MutationRequest{
		Operation: adldap.MutationDelete,
		DN:        dn,
	})
	if err != nil {
		return fmt.Errorf("delete DFS link %s: %w", dn, err)
	}
	return nil
}

func replaceAttrBytes(ctx context.Context, m directory.Mutator, dn, attr string, value []byte) error {
	dn = strings.TrimSpace(dn)
	if _, err := adldap.ParseDN(dn); err != nil || dn == "" {
		return fmt.Errorf("%w: invalid DN %q", ErrMalformed, dn)
	}
	_, err := m.Mutate(ctx, adldap.MutationRequest{
		Operation: adldap.MutationModify,
		DN:        dn,
		Changes: []adldap.MutationChange{{
			Operation: adldap.MutationReplaceValues,
			Attribute: adldap.Attribute{
				Name:   attr,
				Values: [][]byte{value},
			},
		}},
	})
	if err != nil {
		return fmt.Errorf("modify %s on %s: %w", attr, dn, err)
	}
	return nil
}
