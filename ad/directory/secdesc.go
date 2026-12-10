package directory

import (
	"context"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/ad/internal/ldapread"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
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
