package join

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	ldapgssapi "github.com/otuschhoff/adbind/ad/ldap/gssapi"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

const (
	guidByteLen                = 16
	uacDisallowedComputerFlags = 0x2000 | 0x800 | 2
	maxJoinSPNs                = 256
)

func computerIdentityAttributes() []string {
	return []string{
		"objectClass", schema.AttrSAMAccountName, schema.AttrObjectSID, schema.AttrObjectGUID,
		"dNSHostName", "servicePrincipalName", schema.AttrUserAccountControl, "msDS-KeyVersionNumber",
		"description",
	}
}

type computerDirectory interface {
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
	Add(*ldap.AddRequest) error
	Modify(*ldap.ModifyRequest) error
}

type exactMetadataSearcher struct {
	Searcher interface {
		Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
	}
}

func (searcher exactMetadataSearcher) Search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if request == nil || searcher.Searcher == nil {
		return nil, errors.New("machine ownership search requires searcher and request")
	}
	bounded := *request
	bounded.SizeLimit, bounded.TimeLimit = joinUniqueSearchLimit, joinSearchTimeoutSec
	result, err := searcher.Searcher.Search(&bounded)
	if err != nil {
		return nil, fmt.Errorf("search for machine ownership: %w", err)
	}
	if result == nil || len(result.Entries) != 1 || result.Entries[0] == nil || len(result.Referrals) != 0 {
		return nil, errors.New("domain metadata must be one complete unambiguous directory entry")
	}
	return result, nil
}

func computerIdentityValues(entry *ldap.Entry) (string, string, error) {
	if entry == nil || len(entry.GetAttributeValues(schema.AttrObjectSID)) != 1 || len(entry.GetAttributeValues(schema.AttrObjectGUID)) != 1 {
		return "", "", errors.New("computer readback requires unique SID and GUID")
	}
	sid := ldapattr.ExtractSID(entry.GetAttributeValue(schema.AttrObjectSID))
	guid := entry.GetRawAttributeValue(schema.AttrObjectGUID)
	if sid == "" || len(guid) != guidByteLen {
		return "", "", errors.New("computer readback has invalid SID or GUID")
	}
	return sid, ldapattr.FormatGUID(guid), nil
}

func validateComputerObject(entry *ldap.Entry, account string) error {
	if entry == nil || len(entry.GetAttributeValues(schema.AttrSAMAccountName)) != 1 ||
		!strings.EqualFold(entry.GetAttributeValue(schema.AttrSAMAccountName), account) {
		return errors.New("computer readback does not match the selected account")
	}
	computer := false
	for _, class := range entry.GetAttributeValues("objectClass") {
		computer = computer || strings.EqualFold(class, "computer")
	}
	uac, err := strconv.Atoi(entry.GetAttributeValue(schema.AttrUserAccountControl))
	if !computer || err != nil || uac&workstationTrustAccountUAC == 0 || uac&uacDisallowedComputerFlags != 0 {
		return errors.New("same-name object is not a workstation computer account; refuse modification")
	}
	if _, dnErr := ldap.ParseDN(entry.DN); dnErr != nil || entry.DN == "" {
		return errors.New("computer readback has an invalid object DN")
	}
	_, _, err = computerIdentityValues(entry)
	return err
}

func sameComputerIdentity(expected, observed *ldap.Entry) error {
	if expected == nil || observed == nil {
		return errors.New("protected machine identity is missing")
	}
	sid, guid, err := computerIdentityValues(expected)
	if err != nil {
		return err
	}

	otherSID, otherGUID, err := computerIdentityValues(observed)
	if err != nil {
		return err
	}
	dn, err := ldap.ParseDN(expected.DN)
	if err != nil {
		return fmt.Errorf("parse expected computer DN: %w", err)
	}
	otherDN, err := ldap.ParseDN(observed.DN)
	if err != nil || !dn.EqualFold(otherDN) || sid != otherSID || guid != otherGUID ||
		!strings.EqualFold(expected.GetAttributeValue(schema.AttrSAMAccountName), observed.GetAttributeValue(schema.AttrSAMAccountName)) {
		return errors.New("protected machine identity does not match the selected object SID/GUID/DN; refuse reset or publication")
	}
	return nil
}

func sameDistinguishedName(first, second string) bool {
	a, err := ldap.ParseDN(first)
	if err != nil || len(a.RDNs) == 0 {
		return false
	}
	b, err := ldap.ParseDN(second)
	return err == nil && b != nil && len(b.RDNs) != 0 && a.EqualFold(b)
}

func uniqueKeytabPrincipals(principals []string) []string {
	seen := make(map[string]bool, len(principals))
	unique := make([]string, 0, len(principals))
	for _, principal := range principals {
		if !seen[principal] {
			unique = append(unique, principal)
			seen[principal] = true
		}
	}
	return unique
}

func mergeOwnedSPNs(existing, required []string) []string {
	seen := make(map[string]bool, len(existing)+len(required))
	merged := make([]string, 0, len(existing)+len(required))
	add := func(list []string) {
		for _, spn := range list {
			key := strings.ToLower(spn)
			if !seen[key] {
				seen[key] = true
				merged = append(merged, spn)
			}
		}
	}
	add(existing)
	add(required)
	return merged
}

func domainOnlyControls() []ldap.Control {
	return []ldap.Control{ldap.NewControlString(oidDomainScopeControl, true, "")}
}

func validatedComputerDN(name, container, baseDN string) (string, error) {
	base, err := ldap.ParseDN(baseDN)
	if err != nil || len(base.RDNs) == 0 {
		return "", errors.New("computer container requires a valid domain base DN")
	}
	if container == "" {
		container = defaultComputerContainer
	}
	target, err := ldap.ParseDN(container)
	if err != nil || len(target.RDNs) == 0 {
		return "", errors.New("computer OU/container is not a valid nonempty DN")
	}
	full, err := validateContainerRDNs(target)
	if err != nil {
		return "", err
	}
	if !full {
		container += "," + baseDN
		target, err = ldap.ParseDN(container)
		if err != nil {
			return "", fmt.Errorf("parse requested computer container: %w", err)
		}
	}
	if !base.AncestorOfFold(target) {
		return "", errors.New("computer container must be inside the verified domain naming context")
	}
	valid, err := ValidateComputerName(name)
	if err != nil {
		return "", err
	}
	return "CN=" + ldap.EscapeDN(strings.ToUpper(valid)) + "," + container, nil
}

func validateContainerRDNs(target *ldap.DN) (bool, error) {
	full := false
	for _, rdn := range target.RDNs {
		if len(rdn.Attributes) != 1 {
			return false, errors.New("computer container must use single-valued OU/CN/DC RDNs")
		}
		attribute := rdn.Attributes[0]
		if !strings.EqualFold(attribute.Type, "CN") && !strings.EqualFold(attribute.Type, "OU") && !strings.EqualFold(attribute.Type, "DC") || attribute.Value == "" {
			return false, errors.New("computer container must use nonempty OU/CN/DC RDNs")
		}
		full = full || strings.EqualFold(attribute.Type, "DC")
	}
	return full, nil
}

func refuseForeignSPNs(conn computerDirectory, baseDN string, own *ldap.Entry, spns []string) error {
	if len(spns) > maxJoinSPNs {
		return errors.New("computer SPN set exceeds the bounded 256-value join limit")
	}
	for _, spn := range uniqueSPNsCaseInsensitive(spns) {
		result, err := conn.Search(ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
			joinUniqueSearchLimit, joinSearchTimeoutSec, false, "(servicePrincipalName="+ldap.EscapeFilter(spn)+")", []string{schema.AttrObjectGUID}, domainOnlyControls()))
		if err != nil {
			return fmt.Errorf("verify SPN ownership before mutation: %w", err)
		}
		if result == nil || len(result.Referrals) != 0 || len(result.Entries) > 1 {
			return errors.New("SPN ownership is ambiguous or referred; refuse mutation")
		}
		if len(result.Entries) == 0 {
			continue
		}
		entry := result.Entries[0]
		if entry == nil {
			return errors.New("SPN ownership entry is missing; refuse mutation")
		}
		if !sameSPNOwner(entry, own) {
			return fmt.Errorf("SPN %q belongs to another object; refuse reassignment", spn)
		}
	}

	return nil
}

func sameSPNOwner(entry, own *ldap.Entry) bool {
	dn, err := ldap.ParseDN(entry.DN)
	if err != nil || own == nil {
		return false
	}
	ownDN, err := ldap.ParseDN(own.DN)
	return err == nil && dn.EqualFold(ownDN) &&
		bytes.Equal(entry.GetRawAttributeValue(schema.AttrObjectGUID), own.GetRawAttributeValue(schema.AttrObjectGUID))
}

func verifyProtectedComputerIdentity(ctx context.Context, appLogger *logging.Logger, opts *resolvedOptions, ldapURL, ldapHost, keytabPath, baseDN string) (_ *ldap.Entry, resultErr error) {
	creds, err := newJoinCredentials(appLogger, opts, keytabPath, ldapHost)
	if err != nil {
		return nil, fmt.Errorf("authenticate candidate machine over verified TLS: %w", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), joinCloseTimeout)
		defer cancel()
		resultErr = errors.Join(resultErr, creds.Close(cleanup))
	}()
	binder, err := ldapgssapi.New(creds, joinRealm(opts))
	if err != nil {
		return nil, fmt.Errorf("authenticate candidate machine over verified TLS: %w", err)
	}
	trust, err := adldap.NewTrust(adldap.TrustPolicy{Protection: "tls", CAFile: opts.TLSCAPath})
	if err != nil {
		return nil, fmt.Errorf("authenticate candidate machine over verified TLS: %w", err)
	}
	client, err := adldap.New(adldap.Options{
		Endpoint:   ldapURL,
		Trust:      trust,
		Protection: "tls",
		Dialer:     joinDirectoryDialer{logger: appLogger, resolver: opts.resolver},
		Binder:     binder,
		Hooks:      joinObserveHooks(appLogger),
	})
	if err != nil {
		return nil, fmt.Errorf("authenticate candidate machine over verified TLS: %w", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), joinCloseTimeout)
		defer cancel()
		resultErr = errors.Join(resultErr, client.Close(cleanup))
	}()
	entries, err := client.Query(ctx, adldap.SearchRequest{
		BaseDN:       baseDN,
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    joinUniqueSearchLimit,
		TimeLimit:    joinSearchTimeoutSec,
		Filter:       "(sAMAccountName=" + adldap.EscapeFilter(opts.ComputerAccount) + ")",
		Attributes:   computerIdentityAttributes(),
		Controls:     []adldap.SearchControl{{OID: "1.2.840.113556.1.4.1339", Criticality: true}},
	})
	if err != nil {
		return nil, fmt.Errorf("protected machine identity read: %w", err)
	}
	if len(entries) != 1 {
		return nil, errors.New("protected machine identity is missing, ambiguous or referred")
	}
	entry := sdkEntryToLDAPEntry(entries[0])
	if err := validateComputerObject(entry, opts.ComputerAccount); err != nil {
		return nil, err
	}
	if !strings.EqualFold(strings.TrimSuffix(entry.GetAttributeValue("dNSHostName"), "."), opts.FQDN) {
		return nil, errors.New("protected computer DNS identity does not match this physical host")
	}
	return entry, nil
}

func sdkEntryToLDAPEntry(entry adldap.Entry) *ldap.Entry {
	attrs := make([]*ldap.EntryAttribute, 0, len(entry.Attributes))
	for _, attr := range entry.Attributes {
		values := make([]string, len(attr.Values))
		byteValues := make([][]byte, len(attr.Values))
		for i, raw := range attr.Values {
			byteValues[i] = append([]byte(nil), raw...)
			values[i] = string(raw)
		}
		attrs = append(attrs, &ldap.EntryAttribute{
			Name:       attr.Name,
			Values:     values,
			ByteValues: byteValues,
		})
	}
	return &ldap.Entry{DN: entry.DN, Attributes: attrs}
}

func stageCandidateKeytab(path string, body []byte) (_ string, err error) {
	path, err = filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve candidate keytab destination: %w", err)
	}
	if parentErr := netutil.ValidateOwnedParents(path); parentErr != nil {
		return "", fmt.Errorf("check candidate keytab parents: %w", parentErr)
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".adjoin-candidate-*")
	if err != nil {
		return "", fmt.Errorf("create candidate keytab: %w", err)
	}
	defer func() {
		err = errors.Join(err, file.Close())
		if err != nil {
			err = errors.Join(err, os.Remove(file.Name()))
		}
	}()
	if _, err = file.Write(body); err != nil {
		return "", fmt.Errorf("write candidate keytab: %w", err)
	}
	if err = file.Sync(); err != nil {
		return "", fmt.Errorf("sync candidate keytab: %w", err)
	}
	return file.Name(), nil
}

func removeCandidate(path string, resultErr *error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		*resultErr = errors.Join(*resultErr, fmt.Errorf("remove candidate keytab: %w", err))
	}
}
