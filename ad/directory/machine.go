package directory

import (
	"context"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/ldap/v3"
)

const (
	machineClassAttribute = schema.AttrObjectClass
	maxMachineDNBytes     = 2048
	maxMachineSAMBytes    = 1024
)

// MachineAccount is a caller-owned AD computer projection, not evidence that
// the computer is enabled, trusted, or authenticated. GUID and SID retain
// their LDAP byte order; the zero value does not represent a decoded entry.
type MachineAccount struct {
	DN                 string
	SAMAccountName     string
	GUID               [16]byte
	SID                [28]byte
	UserAccountControl uint32
}

// DecodeMachineAccount validates and projects one complete computer entry
// without I/O. It requires a non-root DN (at most 2048 bytes), a full SAM
// ending in '$' (at most 1024 bytes), a nonzero binary GUID, a binary domain
// account SID, and an unsigned decimal UAC.
// Unknown attributes are ignored. Missing, ambiguous, incomplete, or malformed
// projected data returns the corresponding directory error and a zero value.
func DecodeMachineAccount(entry *adldap.Entry) (MachineAccount, error) {
	account, _, err := decodeMachineAccount(entry)
	return account, err
}

// ReadMachineAccount looks up a full machine SAM (including '$') below an
// explicit base DN. The same byte limits as [DecodeMachineAccount] apply
// to the base and SAM. It calls searcher once with a two-entry size limit, a
// critical domain-scope control, and no caller-side retries. The caller owns
// transport protection, endpoint selection, deadlines, and paging; use an
// unpaged searcher for one wire request. The searcher must report incomplete
// results, including referrals and LDAP limit errors, as errors.
// Search errors take precedence over returned rows. Success requires one
// matching descendant and does not prove socket identity or machine authority.
func ReadMachineAccount(ctx context.Context, searcher Searcher, base, sam string) (MachineAccount, error) {
	if ctx == nil || searcher == nil {
		return MachineAccount{}, fmt.Errorf("machine account read requires context and searcher: %w", ErrMalformed)
	}
	if !validMachineSAM(sam) {
		return MachineAccount{}, fmt.Errorf("invalid machine account selector: %w", ErrMalformed)
	}
	baseDN, err := parseMachineDN(base)
	if err != nil {
		return MachineAccount{}, fmt.Errorf("machine account search base: %w", err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return MachineAccount{}, fmt.Errorf("start machine account search: %w", ctxErr)
	}
	rows, err := searcher.Search(ctx, machineAccountRequest(base, sam))
	if err != nil {
		return MachineAccount{}, fmt.Errorf("search machine account: %w", err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return MachineAccount{}, fmt.Errorf("finish machine account search: %w", ctxErr)
	}
	account, err := confirmMachineAccount(rows, baseDN, sam)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return MachineAccount{}, fmt.Errorf("finish machine account read: %w", ctxErr)
	}
	return account, err
}

const (
	uniqueSearchSizeLimit = 2
	maxUint32DecimalLen   = 10
)

func machineAccountRequest(base, sam string) *ldap.SearchRequest {
	return ldap.NewSearchRequest(
		base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, uniqueSearchSizeLimit, 0, false,
		"(&(objectClass=computer)("+schema.AttrSAMAccountName+"="+ldap.EscapeFilter(sam)+"))",
		[]string{
			machineClassAttribute, schema.AttrObjectGUID, schema.AttrObjectSID,
			schema.AttrSAMAccountName, schema.AttrUserAccountControl,
		},
		[]ldap.Control{ldap.NewControlString(ldap.ControlTypeMicrosoftDomainScope, true, "")},
	)
}

func confirmMachineAccount(rows []adldap.Entry, baseDN *ldap.DN, sam string) (MachineAccount, error) {
	switch len(rows) {
	case 0:
		return MachineAccount{}, ErrNotFound
	case 1:
	default:
		return MachineAccount{}, ErrAmbiguous
	}
	account, dn, err := decodeMachineAccount(&rows[0])
	if err != nil {
		return MachineAccount{}, err
	}
	if !baseDN.AncestorOfFold(dn) || !strings.EqualFold(account.SAMAccountName, sam) {
		return MachineAccount{}, fmt.Errorf("machine account does not match the requested base and sam: %w", ErrMalformed)
	}
	return account, nil
}

func decodeMachineAccount(entry *adldap.Entry) (MachineAccount, *ldap.DN, error) {
	if entry == nil {
		return MachineAccount{}, nil, ErrMalformed
	}
	dn, err := parseMachineDN(entry.DN)
	if err != nil {
		return MachineAccount{}, nil, err
	}
	account, err := projectMachineAccount(entry)
	if err != nil {
		return MachineAccount{}, nil, err
	}
	account.DN = entry.DN
	return account, dn, nil
}

func projectMachineAccount(entry *adldap.Entry) (MachineAccount, error) {
	if err := checkMachineClass(entry); err != nil {
		return MachineAccount{}, fmt.Errorf("%s: %w", machineClassAttribute, err)
	}
	sam, err := machineScalar(entry, schema.AttrSAMAccountName)
	if err != nil {
		return MachineAccount{}, err
	}
	if !validMachineSAM(string(sam)) {
		return MachineAccount{}, fmt.Errorf("%s: %w", schema.AttrSAMAccountName, ErrMalformed)
	}
	account := MachineAccount{SAMAccountName: string(sam)}
	if idErr := loadMachineIDs(entry, &account); idErr != nil {
		return MachineAccount{}, idErr
	}
	uac, err := machineScalar(entry, schema.AttrUserAccountControl)
	if err != nil {
		return MachineAccount{}, err
	}
	if len(uac) > maxUint32DecimalLen {
		return MachineAccount{}, fmt.Errorf("%s: %w", schema.AttrUserAccountControl, ErrMalformed)
	}
	flags, err := strconv.ParseUint(string(uac), 10, 32)
	if err != nil {
		return MachineAccount{}, fmt.Errorf("%s: %w", schema.AttrUserAccountControl, ErrMalformed)
	}
	account.UserAccountControl = uint32(flags)
	return account, nil
}

func loadMachineIDs(entry *adldap.Entry, account *MachineAccount) error {
	guid, err := machineScalar(entry, schema.AttrObjectGUID)
	if err != nil {
		return err
	}
	if len(guid) != len(account.GUID) || [16]byte(guid) == [16]byte{} {
		return fmt.Errorf("%s: %w", schema.AttrObjectGUID, ErrMalformed)
	}
	sid, err := machineScalar(entry, schema.AttrObjectSID)
	if err != nil {
		return err
	}
	// Revision, count and big-endian authority precede the LE subauthorities.
	if len(sid) != len(account.SID) ||
		[8]byte(sid) != [8]byte{1, 5, 0, 0, 0, 0, 0, 5} ||
		binary.LittleEndian.Uint32(sid[8:12]) != 21 {
		return fmt.Errorf("%s: %w", schema.AttrObjectSID, ErrMalformed)
	}
	account.GUID, account.SID = [16]byte(guid), [28]byte(sid)
	return nil
}

func checkMachineClass(entry *adldap.Entry) error {
	attr, err := findAttribute(entry, machineClassAttribute)
	if err != nil {
		return err
	}
	if attr == nil || len(attr.Values) == 0 || len(attr.Values) == 1 && len(attr.Values[0]) == 0 {
		return ErrMissingAttribute
	}
	for _, value := range attr.Values {
		if len(value) == len("computer") && strings.EqualFold(string(value), "computer") {
			return nil
		}
	}
	return ErrMalformed
}

func machineScalar(entry *adldap.Entry, name string) ([]byte, error) {
	attr, err := findAttribute(entry, name)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%s: %w", name, err)
	case attr == nil || len(attr.Values) == 0:
		return nil, fmt.Errorf("%s: %w", name, ErrMissingAttribute)
	case len(attr.Values) != 1:
		return nil, fmt.Errorf("%s: %w", name, ErrAmbiguousAttribute)
	case len(attr.Values[0]) == 0:
		return nil, fmt.Errorf("%s: %w", name, ErrMissingAttribute)
	default:
		return attr.Values[0], nil
	}
}

func validMachineSAM(sam string) bool {
	return len(sam) > 1 && len(sam) <= maxMachineSAMBytes && strings.HasSuffix(sam, "$") &&
		utf8.ValidString(sam) && !strings.ContainsFunc(sam, unicode.IsControl)
}

func parseMachineDN(value string) (*ldap.DN, error) {
	if len(value) > maxMachineDNBytes || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return nil, ErrMalformed
	}
	dn, err := ldap.ParseDN(value)
	if err != nil || len(dn.RDNs) == 0 {
		return nil, fmt.Errorf("expected a non-root ldap dn: %w", ErrMalformed)
	}
	return dn, nil
}
