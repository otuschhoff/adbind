package directory

import (
	"context"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/ad/internal/ldapread"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

const (
	attrNTSecurityDescriptor       = "nTSecurityDescriptor"
	sdFlagsDACL              int32 = 0x04
	sdFlagsSACL              int32 = 0x08
)

// Mutator executes bounded single-endpoint LDAP mutations. *adldap.Client
// implements Mutator directly, and *adclient.Client exposes one via
// (*adclient.Client).DirectoryMutator().
type Mutator interface {
	Mutate(context.Context, adldap.MutationRequest) (adldap.MutationResult, error)
}

// ReadSecurityDescriptor reads and decodes the binary nTSecurityDescriptor
// attribute on dn using LDAP_SERVER_SD_FLAGS_OID (sdFlags, e.g. 0x07 for
// Owner+Group+DACL or 0x04 for DACL only).
func ReadSecurityDescriptor(
	ctx context.Context,
	searcher Searcher,
	dn string,
	sdFlags int32,
) (secdesc.SecurityDescriptor, error) {
	if ctx == nil || searcher == nil {
		return secdesc.SecurityDescriptor{}, fmt.Errorf("read security descriptor: %w: context and searcher required", ErrMalformed)
	}
	if err := validateDirectoryDN(dn); err != nil {
		return secdesc.SecurityDescriptor{}, fmt.Errorf("read security descriptor dn: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return secdesc.SecurityDescriptor{}, fmt.Errorf("start read security descriptor: %w", err)
	}

	wireReq, err := ldapread.WireSearchRequest(adldap.SearchRequest{
		BaseDN:       dn,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       filterAllObjects,
		Attributes:   []string{attrNTSecurityDescriptor},
		Controls:     []adldap.SearchControl{adldap.SDFlagsControl(sdFlags)},
	})
	if err != nil {
		return secdesc.SecurityDescriptor{}, fmt.Errorf("build security descriptor request: %w", err)
	}
	entries, err := searcher.Search(ctx, wireReq)
	if err != nil {
		return secdesc.SecurityDescriptor{}, fmt.Errorf("search security descriptor: %w", err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return secdesc.SecurityDescriptor{}, fmt.Errorf("finish security descriptor search: %w", ctxErr)
	}
	if len(entries) == 0 {
		return secdesc.SecurityDescriptor{}, ErrNotFound
	}
	if len(entries) != 1 {
		return secdesc.SecurityDescriptor{}, fmt.Errorf("read security descriptor: %w: expected 1 entry", ErrMalformed)
	}
	raw, err := enrollmentBinaryScalar(&entries[0], attrNTSecurityDescriptor)
	if err != nil {
		return secdesc.SecurityDescriptor{}, fmt.Errorf("read %s: %w", attrNTSecurityDescriptor, err)
	}
	if len(raw) == 0 {
		return secdesc.SecurityDescriptor{}, fmt.Errorf("read %s: %w", attrNTSecurityDescriptor, ErrMissingAttribute)
	}
	sd, err := secdesc.Decode(raw)
	if err != nil {
		return secdesc.SecurityDescriptor{}, fmt.Errorf("decode %s: %w", attrNTSecurityDescriptor, err)
	}
	return sd, nil
}

// WriteDACL encodes sd and writes its DACL portion to dn's
// nTSecurityDescriptor attribute with LDAP_SERVER_SD_FLAGS_OID=4 (DACL).
func WriteDACL(ctx context.Context, mutator Mutator, dn string, sd secdesc.SecurityDescriptor) error {
	return writeSecurityDescriptor(ctx, mutator, dn, sd, sdFlagsDACL, "dacl")
}

// WriteSACL encodes sd and writes its SACL portion to dn's
// nTSecurityDescriptor attribute with LDAP_SERVER_SD_FLAGS_OID=8 (SACL).
func WriteSACL(ctx context.Context, mutator Mutator, dn string, sd secdesc.SecurityDescriptor) error {
	return writeSecurityDescriptor(ctx, mutator, dn, sd, sdFlagsSACL, "sacl")
}

func writeSecurityDescriptor(
	ctx context.Context,
	mutator Mutator,
	dn string,
	sd secdesc.SecurityDescriptor,
	sdFlags int32,
	label string,
) error {
	if ctx == nil || mutator == nil || isNilInterface(mutator) {
		return fmt.Errorf("write %s: %w: context and mutator required", label, ErrMalformed)
	}
	dn = strings.TrimSpace(dn)
	if err := validateDirectoryDN(dn); err != nil {
		return fmt.Errorf("write %s dn: %w", label, err)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start write %s: %w", label, err)
	}
	wire, err := secdesc.Encode(sd)
	if err != nil {
		return fmt.Errorf("encode security descriptor: %w", err)
	}
	req := adldap.MutationRequest{
		Operation: adldap.MutationModify,
		DN:        dn,
		Changes: []adldap.MutationChange{
			{
				Operation: adldap.MutationReplaceValues,
				Attribute: adldap.Attribute{
					Name:   attrNTSecurityDescriptor,
					Values: [][]byte{wire},
				},
			},
		},
		Controls: []adldap.MutationControl{
			adldap.ToMutationControl(adldap.SDFlagsControl(sdFlags)),
		},
	}
	if _, err := mutator.Mutate(ctx, req); err != nil {
		return fmt.Errorf("write %s on %q: %w", label, dn, err)
	}
	return nil
}

// ResolveTrusteeSID resolves a trustee specification — either a raw SID string
// ("S-1-..."), a well-known SID display name ("Everyone", "SYSTEM", etc.), or
// a domain security principal resolved via [ResolvePrincipal] — into its parsed
// [secdesc.SID] and display label.
func ResolveTrusteeSID(
	ctx context.Context,
	q Querier,
	domainBase, trustee string,
) (secdesc.SID, string, error) {
	trimmed := strings.TrimSpace(trustee)
	if trimmed == "" {
		return secdesc.SID{}, "", fmt.Errorf("resolve trustee sid: %w: trustee is empty", ErrMalformed)
	}
	if strings.HasPrefix(strings.ToUpper(trimmed), "S-1-") {
		sid, err := secdesc.ParseSID(trimmed)
		if err != nil {
			return secdesc.SID{}, "", fmt.Errorf("parse trustee sid %q: %w", trimmed, err)
		}
		label, ok := secdesc.WellKnownSIDName(sid.String())
		if !ok {
			label = sid.String()
		}
		return sid, label, nil
	}
	if sid, name, ok := secdesc.LookupWellKnownSID(trimmed); ok {
		return sid, name, nil
	}
	entry, err := ResolvePrincipal(ctx, q, domainBase, trimmed, []string{schema.AttrObjectSID, schema.AttrSAMAccountName, schema.AttrCN})
	if err != nil {
		return secdesc.SID{}, "", err
	}
	sid, ok := entry.SID()
	if !ok {
		return secdesc.SID{}, "", fmt.Errorf("resolve trustee %q: %w: missing %s", trustee, ErrMissingAttribute, schema.AttrObjectSID)
	}
	label := entry.Text(schema.AttrSAMAccountName)
	if label == "" {
		label = entry.Text(schema.AttrCN)
	}
	if label == "" {
		label = sid.String()
	}
	return sid, label, nil
}

// ResolveACESIDNames collects all unique non-well-known SIDs present in aces
// and resolves them under domainBase via [ResolveSIDsQuery], returning a map of
// canonical SID string to sAMAccountName (falling back to cn).
func ResolveACESIDNames(
	ctx context.Context,
	q Querier,
	domainBase string,
	aces []secdesc.ACE,
) (map[string]string, error) {
	seen := make(map[string]struct{}, len(aces))
	var lookup []secdesc.SID
	for _, ace := range aces {
		sidStr := ace.SID.String()
		if sidStr == "" {
			continue
		}
		if _, dup := seen[sidStr]; dup {
			continue
		}
		if _, known := secdesc.WellKnownSIDName(sidStr); known {
			continue
		}
		seen[sidStr] = struct{}{}
		lookup = append(lookup, ace.SID)
	}
	out := make(map[string]string, len(lookup))
	if len(lookup) == 0 {
		return out, nil
	}
	entries, err := ResolveSIDsQuery(ctx, q, domainBase, lookup, []string{schema.AttrObjectSID, schema.AttrSAMAccountName, schema.AttrCN})
	for sid, row := range entries {
		name := row.Text(schema.AttrSAMAccountName)
		if name == "" {
			name = row.Text(schema.AttrCN)
		}
		if sid != "" && name != "" {
			out[sid] = name
		}
	}
	return out, err
}
