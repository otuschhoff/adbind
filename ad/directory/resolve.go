package directory

import (
	"context"
	"fmt"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

const (
	resolveDNBatchSize    = 32
	attrDistinguishedName = "distinguishedName"
	filterKerberosAccount = "(|(objectClass=user)(objectClass=msDS-ManagedServiceAccount)(objectClass=msDS-GroupManagedServiceAccount))"
)

// ResolveKerberosAccount resolves a realm-qualified Kerberos principal
// ("name@REALM") to its unique Active Directory account object (user, MSA, or
// gMSA) under domainBase, verifying that realm matches expectedRealm and that
// the returned entry carries a valid objectGUID, objectSid, and matching
// sAMAccountName or userPrincipalName within domainBase.
func ResolveKerberosAccount(
	ctx context.Context,
	q Querier,
	domainBase, principal, expectedRealm string,
) (*adldap.Entry, error) {
	if ctx == nil || isNilInterface(q) {
		return nil, fmt.Errorf("resolve kerberos account: %w: context and querier required", ErrMalformed)
	}
	domainDN, err := adldap.ParseDN(strings.TrimSpace(domainBase))
	if err != nil {
		return nil, fmt.Errorf("resolve kerberos account base: %w", ErrMalformed)
	}
	principal = strings.TrimSpace(principal)
	name, realm, ok := strings.Cut(principal, "@")
	if !ok || name == "" || realm == "" || strings.ContainsAny(name, "/\\") || strings.ContainsAny(realm, "@/\\") ||
		(expectedRealm != "" && !strings.EqualFold(realm, strings.TrimSpace(expectedRealm))) {
		return nil, fmt.Errorf("resolve kerberos account %q: %w", principal, ErrMalformed)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("start resolve kerberos account: %w", ctxErr)
	}

	filter := FilterAnd(
		filterKerberosAccount,
		FilterOr(
			FilterEquals(attrUPN, principal),
			FilterEquals(schema.AttrSAMAccountName, name),
		),
	)
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       domainDN.String(),
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       filter,
		Attributes:   []string{schema.AttrSAMAccountName, attrUPN, schema.AttrObjectSID, schema.AttrObjectGUID},
	})
	if err != nil {
		return nil, fmt.Errorf("query kerberos account %q: %w", principal, err)
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	if len(rows) > 1 {
		return nil, fmt.Errorf("kerberos account %q: %w", principal, ErrAmbiguous)
	}
	row := ownedEntry(rows[0])
	dn, dnErr := adldap.ParseDN(row.DN)
	_, guidOK := row.GUID()
	_, sidOK := row.SID()
	sam := row.Text(schema.AttrSAMAccountName)
	upn := row.Text(attrUPN)
	if dnErr != nil || !domainDN.EqualOrAncestorOf(dn) || !guidOK || !sidOK || sam == "" ||
		(!strings.EqualFold(sam, name) && !strings.EqualFold(upn, principal)) {
		return nil, fmt.Errorf("resolve kerberos account %q: %w: incomplete or mismatched identity", principal, ErrMalformed)
	}
	return row, nil
}

// PartitionDNsByDomain parses rawDNs and partitions them relative to domainDN:
//   - local: unique canonical DNs within domainDN (via (*adldap.DN).InSameDomain)
//   - foreign: raw DNs that parsed cleanly but belong to another domain/partition
//   - invalid: raw strings that failed RFC 4514 DN parsing
//
//nolint:revive // DNs is the plural of DN (Distinguished Name), not DNS.
func PartitionDNsByDomain(domainDN *adldap.DN, rawDNs []string) ([]string, []string, []string) {
	var local, foreign, invalid []string
	seen := make(map[string]struct{}, len(rawDNs))
	for _, raw := range rawDNs {
		dn, err := adldap.ParseDN(raw)
		if err != nil {
			invalid = append(invalid, raw)
			continue
		}
		if domainDN == nil || !dn.InSameDomain(domainDN) {
			foreign = append(foreign, raw)
			continue
		}
		canonical := dn.String()
		key := strings.ToLower(canonical)
		if _, dup := seen[key]; !dup {
			seen[key] = struct{}{}
			local = append(local, canonical)
		}
	}
	return local, foreign, invalid
}

// ResolveDNs resolves a slice of distinguished names under domainBase in
// bounded batches of 32 via (|(distinguishedName=...)) filters, returning
// caller-owned entries keyed by canonical lowercase RFC 4514 DN.
//
// Input DNs are validated and canonicalized via [adldap.ParseDN]; DNs outside
// domainBase are skipped cleanly, and duplicates (case- or spacing-variant)
// are deduplicated before querying.
//
//nolint:revive // DNs is the plural of DN (Distinguished Name), not DNS.
func ResolveDNs(
	ctx context.Context,
	q Querier,
	domainBase string,
	dns []string,
	attrs []string,
) (map[string]*adldap.Entry, error) {
	if ctx == nil || isNilInterface(q) {
		return nil, fmt.Errorf("resolve dns: %w: context and querier required", ErrMalformed)
	}
	domainBase = strings.TrimSpace(domainBase)
	if err := validateDirectoryDN(domainBase); err != nil {
		return nil, fmt.Errorf("resolve dns base: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start resolve dns: %w", err)
	}
	if len(dns) == 0 {
		return map[string]*adldap.Entry{}, nil
	}

	domainDN, err := adldap.ParseDN(domainBase)
	if err != nil {
		return nil, fmt.Errorf("parse resolve dns base: %w", err)
	}
	inDomain, err := filterAndDedupDistinguishedNames(dns, domainDN)
	if err != nil {
		return nil, err
	}
	if len(inDomain) == 0 {
		return map[string]*adldap.Entry{}, nil
	}

	reqAttrs := ensureAttrPresent(attrs, attrDistinguishedName)
	result := make(map[string]*adldap.Entry, len(inDomain))
	for start := 0; start < len(inDomain); start += resolveDNBatchSize {
		end := min(start+resolveDNBatchSize, len(inDomain))
		if err := resolveDNBatch(ctx, q, domainBase, inDomain[start:end], reqAttrs, result); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// ResolveDNAccounts resolves a slice of distinguished names under domainBase
// via [ResolveDNs] and returns a map keyed by canonical lowercase RFC 4514 DN
// to sAMAccountName (falling back to cn when sAMAccountName is absent).
func ResolveDNAccounts(
	ctx context.Context,
	q Querier,
	domainBase string,
	dns []string,
) (map[string]string, error) {
	entries, err := ResolveDNs(ctx, q, domainBase, dns, []string{schema.AttrSAMAccountName, schema.AttrCN})
	out := make(map[string]string, len(entries))
	for key, row := range entries {
		name := row.Text(schema.AttrSAMAccountName)
		if name == "" {
			name = row.Text(schema.AttrCN)
		}
		if name != "" {
			out[key] = name
		}
	}
	return out, err
}

func filterAndDedupDistinguishedNames(rawList []string, domainDN *adldap.DN) ([]string, error) {
	seen := make(map[string]struct{}, len(rawList))
	out := make([]string, 0, len(rawList))
	for _, raw := range rawList {
		trimmed := strings.TrimSpace(raw)
		if err := validateDirectoryDN(trimmed); err != nil {
			return nil, fmt.Errorf("resolve dns entry: %w", err)
		}
		parsed, err := adldap.ParseDN(trimmed)
		if err != nil {
			return nil, fmt.Errorf("parse resolve dn %q: %w", trimmed, err)
		}
		if !domainDN.EqualOrAncestorOf(parsed) {
			continue
		}
		canon := adldap.FormatRDNs(parsed.RDNs())
		key := strings.ToLower(canon)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, canon)
	}
	return out, nil
}

func resolveDNBatch(
	ctx context.Context,
	q Querier,
	domainBase string,
	batch []string,
	attrs []string,
	dest map[string]*adldap.Entry,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("resolve dn batch: %w", err)
	}
	var b strings.Builder
	b.WriteString("(|")
	for _, dn := range batch {
		b.WriteString("(")
		b.WriteString(attrDistinguishedName)
		b.WriteString("=")
		b.WriteString(adldap.EscapeFilter(dn))
		b.WriteString(")")
	}
	b.WriteString(")")

	req := adldap.SearchRequest{
		BaseDN:       domainBase,
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		Filter:       b.String(),
		Attributes:   append([]string(nil), attrs...),
	}
	entries, err := q.Query(ctx, req)
	if err != nil {
		return fmt.Errorf("resolve dn batch: %w", err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("finish resolve dn batch: %w", ctxErr)
	}
	for i := range entries {
		dn := entries[i].DN
		if dn == "" {
			dn = entries[i].Text(attrDistinguishedName)
		}
		if dn == "" {
			continue
		}
		key, kErr := canonicalDNKey(dn)
		if kErr != nil {
			continue
		}
		dest[key] = ownedEntry(entries[i])
	}
	return nil
}
