package join

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/ldap/v3"
)

func ensureComputerAccount(conn computerDirectory, baseDN string, opts *resolvedOptions, netbiosName string) (string, error) {
	entry, _, err := findExistingComputer(conn, baseDN, opts.ComputerAccount)
	if err != nil {
		return "", err
	}
	computerDN, err := validatedComputerDN(opts.ComputerShort, opts.ComputerOU, baseDN)
	if err != nil {
		return "", err
	}
	if entry != nil {
		if opts.ownedObject == nil {
			return "", errors.New("existing account requires verified machine-key ownership before any modification")
		}
		if identityErr := sameComputerIdentity(entry, opts.ownedObject); identityErr != nil {
			return "", identityErr
		}
	}
	if spnErr := refuseForeignSPNs(conn, baseDN, entry, opts.HostSPNs); spnErr != nil {
		return "", spnErr
	}
	if entry == nil {
		entry, err = createComputerAccount(conn, opts, baseDN, netbiosName, computerDN)
		if err != nil {
			return "", err
		}
	} else {
		verbosef(opts.Verbose, "using existing computer account: %s", entry.DN)
	}
	if err := finalizeComputerAccount(conn, opts, baseDN, entry); err != nil {
		return "", err
	}
	opts.ownedObject = entry
	verbosef(opts.Verbose, "phase 2 complete: SPNs added and attributes finalized")
	return entry.DN, nil
}

// Phase 2 adds SPNs and finalizes attributes in a separate operation to avoid creation conflicts.
func finalizeComputerAccount(conn computerDirectory, opts *resolvedOptions, baseDN string, entry *ldap.Entry) error {
	_, guid, err := computerIdentityValues(entry)
	if err != nil {
		return err
	}
	modReq := ldap.NewModifyRequest("<GUID="+guid+">", nil)
	modReq.Replace("userPrincipalName", []string{opts.ComputerPrincipal})
	modReq.Replace("dNSHostName", []string{opts.FQDN})
	existingSPNs := entry.GetAttributeValues("servicePrincipalName")
	mergedSPNs := mergeOwnedSPNs(existingSPNs, opts.HostSPNs)
	presentSPNs := make(map[string]bool, len(existingSPNs))
	for _, existing := range existingSPNs {
		presentSPNs[strings.ToLower(existing)] = true
	}
	missingSPNs := make([]string, 0, len(mergedSPNs))
	for _, spn := range mergedSPNs {
		if !presentSPNs[strings.ToLower(spn)] {
			missingSPNs = append(missingSPNs, spn)
		}
	}
	if len(missingSPNs) != 0 {
		modReq.Add("servicePrincipalName", missingSPNs)
	}
	uac := workstationTrustAccountUAC
	if value := entry.GetAttributeValue(schema.AttrUserAccountControl); value != "" {
		current, err := strconv.Atoi(value)
		if err != nil || current&workstationTrustAccountUAC == 0 {
			return errors.New("existing object is not a valid workstation trust account")
		}
		uac |= current
	}
	modReq.Replace(schema.AttrUserAccountControl, []string{strconv.Itoa(uac)})
	modReq.Replace("msDS-SupportedEncryptionTypes", []string{strconv.Itoa(msDSSupportedEncryptionTypesAES)})
	verbosef(opts.Verbose, "setting SPNs and finalizing attributes (phase 2)")
	if err := conn.Modify(modReq); err != nil {
		return annotateLDAPObjectWriteError(err, "add SPNs to computer account", entry.DN, opts.HostSPNs, conn, baseDN, opts.Verbose)
	}
	return nil
}

func createComputerAccount(conn computerDirectory, opts *resolvedOptions, baseDN, netbiosName, computerDN string) (*ldap.Entry, error) {
	var token [16]byte
	if _, err := io.ReadFull(rand.Reader, token[:]); err != nil {
		return nil, fmt.Errorf("generate new-object ownership marker: %w", err)
	}
	marker := fmt.Sprintf("adbind-join:%x", token)
	// Phase 1 creates the account without SPNs; phase 2 adds them.
	addReq := ldap.NewAddRequest(computerDN, nil)
	addReq.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user", "computer"})
	addReq.Attribute("cn", []string{strings.ToUpper(opts.ComputerShort)})
	addReq.Attribute(schema.AttrSAMAccountName, []string{opts.ComputerAccount})
	addReq.Attribute("userPrincipalName", []string{opts.ComputerPrincipal})
	addReq.Attribute("dNSHostName", []string{opts.FQDN})
	addReq.Attribute("description", []string{marker})
	addReq.Attribute(schema.AttrUserAccountControl, []string{strconv.Itoa(workstationTrustAccountUAC)})
	addReq.Attribute("msDS-SupportedEncryptionTypes", []string{strconv.Itoa(msDSSupportedEncryptionTypesAES)})
	if netbiosName != "" {
		addReq.Attribute("displayName", []string{strings.ToUpper(opts.ComputerShort) + " computer account"})
	}
	verbosef(opts.Verbose, "creating computer account (phase 1) without SPNs")
	if err := conn.Add(addReq); err != nil {
		return nil, fmt.Errorf("create computer account %s: %w", computerDN, err)
	}
	verbosef(opts.Verbose, "phase 1 complete: computer account created")
	entry, _, err := findExistingComputer(conn, baseDN, opts.ComputerAccount)
	if err != nil {
		return nil, err
	}
	if entry == nil || !sameDistinguishedName(entry.DN, computerDN) {
		return nil, errors.New("new computer readback did not uniquely identify the created object")
	}
	if len(entry.GetAttributeValues("description")) != 1 || entry.GetAttributeValue("description") != marker {
		return nil, errors.New("new computer readback did not confirm this join's ownership marker")
	}
	if _, _, err := computerIdentityValues(entry); err != nil {
		return nil, err
	}
	return entry, nil
}

func annotateLDAPObjectWriteError(err error, action string, objectDN string, attemptedSPNs []string, conn computerDirectory, baseDN string, verbose bool) error {
	ldapErr, ok := errors.AsType[*ldap.Error](err)
	if !ok {
		return fmt.Errorf("%s %s: %w", action, objectDN, err)
	}
	switch ldapErr.ResultCode {
	case ldap.LDAPResultAttributeOrValueExists:
		if !strings.Contains(strings.ToLower(err.Error()), "serviceprincipalname") {
			return fmt.Errorf("%s %s failed: AD reported duplicate attribute values (LDAP code %d Attribute Or Value Exists). server detail: %w", action, objectDN, ldapErr.ResultCode, err)
		}
		spnDetails := findObjectsWithSPNs(conn, baseDN, attemptedSPNs, verbose)
		if spnDetails != "" {
			msg := fmt.Sprintf("%s %s failed: one or more servicePrincipalName values are already assigned elsewhere in AD (LDAP code %d Attribute Or Value Exists).\nAttempted SPNs:\n  %s\nConflicting assignments:\n%s\nRemove/reassign the conflicting SPN(s) and retry. server detail: %v", action, objectDN, ldapErr.ResultCode, strings.Join(attemptedSPNs, "\n  "), spnDetails, err)
			return errors.New(msg)
		}
		msg := fmt.Sprintf("%s %s failed: one or more servicePrincipalName values are already assigned elsewhere in AD (LDAP code %d Attribute Or Value Exists). attempted SPNs: %s. remove/reassign the conflicting SPN(s) and retry. server detail: %v", action, objectDN, ldapErr.ResultCode, strings.Join(attemptedSPNs, ", "), err)
		return errors.New(msg)
	case ldap.LDAPResultEntryAlreadyExists:
		return fmt.Errorf("%s %s failed: object already exists in AD (LDAP code %d Entry Already Exists). verify whether a stale or differently-cased computer object already exists. server detail: %w", action, objectDN, ldapErr.ResultCode, err)
	case ldap.LDAPResultInsufficientAccessRights:
		return fmt.Errorf("%s %s failed: insufficient AD permissions (LDAP code %d). ensure the admin account can create/update computer objects and servicePrincipalName attributes. server detail: %w", action, objectDN, ldapErr.ResultCode, err)
	default:
		return fmt.Errorf("%s %s: %w", action, objectDN, err)
	}
}

func findObjectsWithSPNs(conn computerDirectory, baseDN string, spns []string, verbose bool) string {
	if conn == nil || baseDN == "" || len(spns) == 0 {
		verbosef(verbose, "SPN lookup skipped: conn=%v, baseDN=%q, spns_count=%d", conn != nil, baseDN, len(spns))
		return ""
	}

	verbosef(verbose, "searching for %d SPNs in baseDN %s", len(spns), baseDN)
	var results []string
	for _, spn := range spns {
		filter := fmt.Sprintf("(servicePrincipalName=%s)", ldap.EscapeFilter(spn))
		verbosef(verbose, "searching for SPN: %s with filter: %s", spn, filter)

		searchReq := ldap.NewSearchRequest(
			baseDN,
			ldap.ScopeWholeSubtree,
			ldap.NeverDerefAliases,
			0,
			0,
			false,
			filter,
			[]string{"cn", "distinguishedName", "dNSHostName"},
			nil,
		)
		result, err := conn.Search(searchReq)
		if err != nil {
			verbosef(verbose, "SPN search failed for %s: %v", spn, err)
			continue
		}

		verbosef(verbose, "found %d entries with SPN %s", len(result.Entries), spn)
		if len(result.Entries) == 0 {
			continue
		}

		for _, entry := range result.Entries {
			cn := entry.GetAttributeValue("cn")
			dn := entry.DN
			fqdn := entry.GetAttributeValue("dNSHostName")
			if fqdn == "" {
				fqdn = "(no dNSHostName)"
			}
			results = append(results, fmt.Sprintf("  SPN: %s, DN: %s, Host: %s, FQDN: %s", spn, dn, cn, fqdn))
		}
	}

	verbosef(verbose, "SPN lookup completed with %d conflicting assignments found", len(results))
	if len(results) == 0 {
		return ""
	}
	return strings.Join(results, "\n")
}

func verbosef(enabled bool, format string, args ...any) {
	if !enabled {
		return
	}
	fmt.Fprintf(os.Stderr, "[adctl join] "+format+"\n", args...)
}

func findExistingComputer(conn computerDirectory, baseDN string, computerAccount string) (*ldap.Entry, bool, error) {
	searchReq := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		joinUniqueSearchLimit,
		joinSearchTimeoutSec,
		false,
		fmt.Sprintf("(sAMAccountName=%s)", ldap.EscapeFilter(computerAccount)),
		computerIdentityAttributes(),
		domainOnlyControls(),
	)
	result, err := conn.Search(searchReq)
	if err != nil {
		return nil, false, fmt.Errorf("search computer account %s: %w", computerAccount, err)
	}
	if result == nil {
		return nil, false, errors.New("computer lookup returned no complete LDAP result")
	}
	if len(result.Entries) != 1 || len(result.Referrals) != 0 {
		if len(result.Entries) == 0 && len(result.Referrals) == 0 {
			return nil, false, nil
		}
		return nil, false, errors.New("computer account lookup is ambiguous or referred; refuse modification")
	}
	if err := validateComputerObject(result.Entries[0], computerAccount); err != nil {
		return nil, false, err
	}
	return result.Entries[0], true, nil
}

func setComputerPassword(conn computerDirectory, computerDN string, password string) error {
	modReq := ldap.NewModifyRequest(computerDN, nil)
	modReq.Replace("unicodePwd", []string{encodeUnicodePassword(password)})
	if err := conn.Modify(modReq); err != nil {
		return fmt.Errorf("set computer password on %s: %w", computerDN, err)
	}
	return nil
}

func updatePostPasswordAttributes(conn computerDirectory, computerDN string) error {
	modReq := ldap.NewModifyRequest(computerDN, nil)
	modReq.Replace("pwdLastSet", []string{"-1"})
	modReq.Replace("msDS-SupportedEncryptionTypes", []string{strconv.Itoa(msDSSupportedEncryptionTypesAES)})
	if err := conn.Modify(modReq); err != nil {
		return fmt.Errorf("finalize computer account %s: %w", computerDN, err)
	}
	return nil
}

func readComputerKVNO(conn computerDirectory, computerDN string) (uint32, error) {
	searchReq := ldap.NewSearchRequest(
		computerDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		joinUniqueSearchLimit,
		joinSearchTimeoutSec,
		false,
		"(objectClass=computer)",
		[]string{"msDS-KeyVersionNumber"},
		nil,
	)
	result, err := conn.Search(searchReq)
	if err != nil {
		return 0, fmt.Errorf("read kvno for %s: %w", computerDN, err)
	}
	if result == nil || len(result.Entries) != 1 || len(result.Referrals) != 0 || result.Entries[0] == nil {
		return 0, fmt.Errorf("computer account %s disappeared after join", computerDN)
	}
	if len(result.Entries[0].GetAttributeValues("msDS-KeyVersionNumber")) != 1 {
		return 0, errors.New("msDS-KeyVersionNumber requires one authoritative value")
	}
	kvnoStr := strings.TrimSpace(result.Entries[0].GetAttributeValue("msDS-KeyVersionNumber"))
	if kvnoStr == "" {
		return 0, errors.New("msDS-KeyVersionNumber is missing; refuse assumed KVNO")
	}
	kvno, err := strconv.Atoi(kvnoStr)
	if err != nil {
		return 0, fmt.Errorf("parse msDS-KeyVersionNumber %q: %w", kvnoStr, err)
	}
	if kvno <= 0 || uint64(kvno) > uint64(^uint32(0)) {
		return 0, errors.New("msDS-KeyVersionNumber must be a positive 32-bit value")
	}
	return uint32(kvno), nil
}

func buildComputerSPNs(_ string, fqdn string) []string {
	fqdnLower := strings.ToLower(strings.TrimSpace(fqdn))
	shortLower, _, _ := strings.Cut(fqdnLower, ".")

	// Use only AD-safe canonical host SPNs for join writes.
	// AD treats SPNs case-insensitively, so keep a deduped lowercase set.
	return uniqueSPNsCaseInsensitive([]string{
		"host/" + shortLower,
		"host/" + fqdnLower,
	})
}

func uniqueSPNsCaseInsensitive(spns []string) []string {
	if len(spns) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(spns))
	out := make([]string, 0, len(spns))
	for _, spn := range spns {
		norm := strings.ToLower(strings.TrimSpace(spn))
		if norm == "" {
			continue
		}
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}

func encodeUnicodePassword(password string) string {
	runes := utf16.Encode([]rune("\"" + password + "\""))
	buf := make([]byte, 2*len(runes))
	for idx, r := range runes {
		binary.LittleEndian.PutUint16(buf[idx*2:], r)
	}
	return string(buf)
}
