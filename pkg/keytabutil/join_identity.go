// Package keytabutil manages Kerberos keytab principals and joined-host identity markers.
package keytabutil

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

const (
	maxJoinMetadataBytes = 16 << 10
	guidByteLen          = 16
	machineSIDParts      = 8
)

// JoinIdentity records the verified directory identity and key version of a joined host.
type JoinIdentity struct {
	Version    int    `json:"version"`
	Domain     string `json:"domain"`
	Principal  string `json:"principal"`
	ObjectDN   string `json:"object_dn"`
	ObjectSID  string `json:"object_sid"`
	ObjectGUID string `json:"object_guid"`
	FQDN       string `json:"fqdn"`
	KVNO       uint32 `json:"kvno"`
}

// JoinIdentityPath returns the ownership metadata path associated with a keytab.
func JoinIdentityPath(keytabPath string) string {
	return keytabPath + ".identity.json"
}

// Validate verifies the identity schema, machine principal, SID, GUID, and key version.
func (identity JoinIdentity) Validate() error {
	parts, err := ParsePrincipal(identity.Principal, strings.ToUpper(identity.Domain))
	guid, guidErr := hex.DecodeString(strings.ReplaceAll(identity.ObjectGUID, "-", ""))
	dn, dnErr := ldap.ParseDN(identity.ObjectDN)
	sidParts := strings.Split(identity.ObjectSID, "-")
	if identity.Version != 1 || err != nil || len(parts) != 1 || !strings.HasSuffix(parts[0], "$") ||
		identity.Domain == "" || identity.FQDN == "" || identity.KVNO == 0 ||
		!strings.HasPrefix(identity.ObjectSID, "S-1-5-21-") || guidErr != nil || len(guid) != guidByteLen ||
		dnErr != nil || len(dn.RDNs) == 0 || len(sidParts) != machineSIDParts {
		return errors.New("invalid joined machine ownership metadata")
	}
	for _, part := range sidParts[4:] {
		if _, err := strconv.ParseUint(part, 10, 32); err != nil {
			return errors.New("invalid joined machine SID")
		}
	}
	return nil
}

// ReadJoinIdentity reads validated ownership metadata adjacent to a keytab.
func ReadJoinIdentity(keytabPath string) (*JoinIdentity, error) {
	return ReadJoinIdentityFile(keytabPath, "")
}

// ReadJoinIdentityFile reads validated ownership metadata from an optional explicit root-controlled path.
func ReadJoinIdentityFile(keytabPath, identityPath string) (*JoinIdentity, error) {
	if keytabPath == "" {
		return nil, errors.New("join identity requires a keytab path")
	}
	if err := CheckJoinPending(keytabPath); err != nil {
		return nil, err
	}
	explicit := identityPath != ""
	if explicit && !filepath.IsAbs(identityPath) {
		return nil, errors.New("explicit join identity path must be absolute")
	}
	if !explicit {
		identityPath = JoinIdentityPath(keytabPath)
	}
	path, err := filepath.Abs(identityPath)
	if err != nil {
		return nil, fmt.Errorf("resolve join identity path: %w", err)
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if explicit {
			return nil, errors.New("explicit root-controlled join identity file is missing")
		}
		return nil, nil //nolint:nilnil // Exported API returns (nil, nil) when implicit join identity file is absent.
	} else if err != nil {
		return nil, fmt.Errorf("inspect join identity: %w", err)
	}
	body, readErr := netutil.ReadRootControlledFile(path, maxJoinMetadataBytes)
	if readErr != nil {
		return nil, fmt.Errorf("read root-controlled join identity %s: %w", path, readErr)
	}
	var identity JoinIdentity
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&identity); err != nil {
		return nil, fmt.Errorf("decode join ownership metadata: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("join ownership metadata contains trailing JSON")
	}
	if err := identity.Validate(); err != nil {
		return nil, err
	}
	return &identity, nil
}
