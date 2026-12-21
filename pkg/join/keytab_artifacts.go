package join

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

func buildMergedKeytab(opts *resolvedOptions, kvno int) ([]byte, error) {
	if kvno <= 0 || uint64(kvno) > uint64(^uint32(0)) || validateHostname(opts.FQDN) != nil || opts.FQDN == "" {
		return nil, errors.New("key derivation requires the actual host FQDN and positive 32-bit KVNO")
	}
	merged := keytab.New()
	defer func() {
		for i := range merged.Entries {
			clear(merged.Entries[i].Key.KeyValue)
		}
	}()
	if existing, err := loadExistingKeytab(opts.KeytabPath); err == nil {
		copyUnreplacedKeytabEntries(merged, existing, opts.Realm, opts.KeytabPrincipals)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load existing keytab %s: %w", opts.KeytabPath, err)
	}

	computerPassword := []byte(opts.ComputerPassword)
	defer clear(computerPassword)
	salt := strings.ToUpper(opts.Realm) + "host" + strings.ToLower(opts.FQDN)
	now := time.Now().UTC()
	encTypes := [...]int32{etypeid.AES256_CTS_HMAC_SHA1_96, etypeid.AES128_CTS_HMAC_SHA1_96}
	for _, principal := range opts.KeytabPrincipals {
		for _, encType := range encTypes {
			if err := merged.AddEntryWithSalt(principal, opts.Realm, computerPassword, salt, "", now, uint32(kvno), encType); err != nil {
				return nil, fmt.Errorf("add keytab entry %s etype %d: %w", principal, encType, err)
			}
		}
	}

	data, err := merged.Marshal()
	if err != nil {
		return nil, fmt.Errorf("marshal keytab: %w", err)
	}
	return data, nil
}

func copyUnreplacedKeytabEntries(merged, existing *keytab.Keytab, realm string, principals []string) {
	for _, entry := range existing.Entries {
		if !shouldReplaceKeytabPrincipal(entry.Principal.Realm, entry.Principal.Components, realm, principals) {
			merged.Entries = append(merged.Entries, entry)
		}
	}
}

func loadExistingKeytab(path string) (*keytab.Keytab, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve existing keytab path: %w", err)
	}
	read := netutil.ReadPrivateFile
	if os.Geteuid() == 0 {
		if _, lstatErr := os.Lstat(path); lstatErr != nil {
			return nil, fmt.Errorf("inspect existing keytab: %w", lstatErr)
		}
		read = netutil.ReadRootPrivateFile
	}
	body, err := read(path, maxJoinArtifactBytes)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	kt := keytab.New()
	if err := kt.Unmarshal(body); err != nil {
		return nil, fmt.Errorf("decode existing keytab: %w", err)
	}
	return kt, nil
}

func shouldReplaceKeytabPrincipal(entryRealm string, components []string, realm string, principals []string) bool {
	if !strings.EqualFold(strings.TrimSpace(entryRealm), strings.TrimSpace(realm)) {
		return false
	}
	joined := strings.Join(components, "/")
	for _, principal := range principals {
		if strings.EqualFold(joined, principal) {
			return true
		}
	}
	return false
}

func buildKeytabPrincipals(computerShort string, fqdn string) []string {
	accountUpper := strings.ToUpper(strings.TrimSpace(computerShort))
	fqdnLower := strings.ToLower(strings.TrimSpace(fqdn))
	shortLower, _, _ := strings.Cut(fqdnLower, ".")
	shortUpper := strings.ToUpper(shortLower)
	return []string{
		accountUpper + "$",
		"host/" + shortLower,
		"host/" + fqdnLower,
		"HOST/" + shortUpper,
		"HOST/" + fqdnLower,
		"RestrictedKrbHost/" + shortUpper,
		"RestrictedKrbHost/" + fqdnLower,
	}
}

func generateMachinePassword(random io.Reader, length int) (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
	if length <= 0 {
		return "", errors.New("password length must be positive")
	}
	raw := make([]byte, length)
	defer clear(raw)
	for index := range raw {
		for {
			var sample [1]byte
			if _, err := io.ReadFull(random, sample[:]); err != nil {
				return "", fmt.Errorf("generate machine password: %w", err)
			}
			if int(sample[0]) < 256-256%len(alphabet) {
				raw[index] = alphabet[int(sample[0])%len(alphabet)]
				break
			}
		}
	}
	return string(raw), nil
}

func writeFileAtomically(path string, data []byte, mode os.FileMode) (retErr error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".adjoin-*")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", path, err)
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			removeErr := os.Remove(tmpPath)
			retErr = errors.Join(retErr, removeErr)
		}
	}()
	if err := preserveArtifactOwner(tmp, path); err != nil {
		return errors.Join(fmt.Errorf("preserve artifact owner for %s: %w", path, err), tmp.Close())
	}
	if n, err := tmp.Write(data); err != nil {
		return errors.Join(fmt.Errorf("write temp file for %s: %w", path, err), tmp.Close())
	} else if n != len(data) {
		return errors.Join(fmt.Errorf("write temp file for %s: %w", path, io.ErrShortWrite), tmp.Close())
	}
	if err := tmp.Chmod(mode); err != nil {
		return errors.Join(fmt.Errorf("chmod temp file for %s: %w", path, err), tmp.Close())
	}
	if err := tmp.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync candidate for %s: %w", path, err), tmp.Close())
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file for %s: %w", path, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	renamed = true
	return syncJoinDirectory(dir)
}
