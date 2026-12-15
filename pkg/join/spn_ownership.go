package join

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

func beginSPNTransaction(ctx context.Context, operation string, resolved *joinedHostConfig) (*joinTransaction, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("SPN mutation requires root for controlled recoverable keytab publication")
	}

	path, err := filepath.Abs(resolved.KeytabPath)
	if err != nil {
		return nil, fmt.Errorf("resolve SPN keytab path: %w", err)
	}
	if err := netutil.ValidateRootControlledParents(path); err != nil {
		return nil, fmt.Errorf("check SPN keytab parents: %w", err)
	}
	return beginJoinTransaction(ctx, operation, resolved.ComputerAccount+"@"+resolved.Realm, path, "")
}

func verifySPNDirectoryState(directory computerDirectory, baseDN, account string, expected *ldap.Entry, spn string, present bool) error {
	actual, _, err := findExistingComputer(directory, baseDN, account)
	if err != nil {
		return err
	}
	if err := sameComputerIdentity(expected, actual); err != nil {
		return err
	}
	found := false
	for _, value := range actual.GetAttributeValues("servicePrincipalName") {
		found = found || strings.EqualFold(spn, value)
	}
	if found != present {
		return errors.New("protected SPN readback does not confirm the requested change; retain recovery artifacts")
	}
	return nil
}

func validatedSPN(spn, realm string) (string, error) {
	if strings.IndexFunc(spn, unicode.IsSpace) >= 0 || strings.ContainsAny(spn, "\\\x00") {
		return "", errors.New("SPN must not contain whitespace, escapes or NUL")
	}
	principal, selectedRealm := parseSPNKeytabPrincipal(spn, realm)
	parts, err := keytabutil.ParsePrincipal(principal+"@"+selectedRealm, realm)
	if err != nil || len(parts) < 2 {
		return "", errors.New("SPN requires service/host in the joined realm")
	}
	return principal, nil
}

func verifySPNAccountOwnership(ctx context.Context, appLogger *logging.Logger, resolved *joinedHostConfig, ldapURL, ldapHost, baseDN string, expected *ldap.Entry) error {
	hostname, err := os.Hostname()
	if err != nil {
		return fmt.Errorf("read hostname for SPN ownership proof: %w", err)
	}
	opts := &resolvedOptions{
		Domain: resolved.Domain, Realm: resolved.Realm, ComputerAccount: resolved.ComputerAccount,
		ComputerPrincipal: resolved.ComputerAccount + "@" + resolved.Realm,
		FQDN:              computeFQDN(hostname, resolved.Domain), TLSCAPath: resolved.TLSCAPath,
	}
	if resolved.JoinIdentity != nil {
		sid, guid, identityErr := computerIdentityValues(expected)
		if identityErr != nil || sid != resolved.JoinIdentity.ObjectSID || !strings.EqualFold(guid, resolved.JoinIdentity.ObjectGUID) {
			return errors.New("SPN target no longer matches root-controlled join ownership")
		}
		if !strings.EqualFold(opts.FQDN, resolved.JoinIdentity.FQDN) {
			return errors.New("physical host DNS name differs from join ownership metadata")
		}
	}
	kt, err := loadExistingKeytab(resolved.KeytabPath)
	if err != nil {
		return err
	}
	body, err := kt.Marshal()
	if err != nil {
		return fmt.Errorf("encode machine keytab for SPN ownership proof: %w", err)
	}
	candidate, stageErr := stageCandidateKeytab(resolved.KeytabPath, body)
	clear(body)
	if stageErr != nil {
		return stageErr
	}
	var proofErr error
	// Run cleanup before returning the proof error, including on panic.
	func() {
		defer removeCandidate(candidate, &proofErr)
		actual, err := verifyProtectedComputerIdentity(ctx, appLogger, opts, ldapURL, ldapHost, candidate, baseDN)
		if err != nil {
			proofErr = fmt.Errorf("refuse SPN modification without machine-key ownership: %w", err)
			return
		}
		proofErr = sameComputerIdentity(expected, actual)
	}()
	return proofErr
}

func collectMachineSPNPrincipals(kt *keytab.Keytab, realm, account string) []string {
	indexes := selectMachineEntryIndexes(kt, realm, account)
	seen := make(map[string]bool)
	var values []string
	for _, entry := range kt.Entries {
		if len(entry.Principal.Components) < 2 || !strings.EqualFold(entry.Principal.Realm, realm) {
			continue
		}
		for _, index := range indexes {
			source := kt.Entries[index]
			if entry.KVNO != source.KVNO || entry.Key.KeyType != source.Key.KeyType || !bytes.Equal(entry.Key.KeyValue, source.Key.KeyValue) {
				continue
			}
			value := strings.Join(entry.Principal.Components, "/") + "@" + entry.Principal.Realm
			if !seen[value] {
				seen[value] = true
				values = append(values, value)
			}
			break
		}
	}
	sort.Strings(values)
	return values
}

func prepareSPNKeytab(resolved *joinedHostConfig, spn string, add bool) (string, bool, error) {
	kt, err := loadExistingKeytab(resolved.KeytabPath)
	if err != nil {
		return "", false, err
	}
	if len(selectMachineEntryIndexes(kt, resolved.Realm, resolved.ComputerAccount)) == 0 {
		return "", false, errors.New("selected machine account has no keytab entries")
	}
	components := strings.Split(spn, "/")
	for _, entry := range kt.Entries {
		if !keytabutil.Matches(entry.Principal.Realm, entry.Principal.Components, resolved.Realm, components) {
			continue
		}
		matching := false
		for _, index := range selectMachineEntryIndexes(kt, resolved.Realm, resolved.ComputerAccount) {
			source := kt.Entries[index]
			matching = matching || entry.KVNO == source.KVNO && entry.Key.KeyType == source.Key.KeyType && bytes.Equal(entry.Key.KeyValue, source.Key.KeyValue)
		}
		if !matching {
			return "", false, errors.New("SPN keytab principal belongs to unrelated keys; refuse mutation")
		}
	}
	body, err := kt.Marshal()
	if err != nil {
		return "", false, fmt.Errorf("encode candidate SPN keytab: %w", err)
	}
	defer clear(body)
	candidate, err := stageCandidateKeytab(resolved.KeytabPath, body)
	if err != nil {
		return "", false, err
	}
	var changed bool
	if add {
		changed, err = addSPNToKeytab(candidate, resolved.Realm, resolved.ComputerAccount, spn)
	} else {
		changed, err = removeSPNFromKeytab(candidate, resolved.Realm, spn)
	}
	return candidate, changed, err
}
