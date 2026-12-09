package domain

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

type (
	// SID is the string representation of a Windows security identifier.
	SID string
	// LdapDN is an LDAP distinguished name.
	LdapDN string
	// GUID is the string representation of an Active Directory object identifier.
	GUID string
	// UserAccountControl holds the flags from the userAccountControl attribute.
	UserAccountControl uint32
	// SAMAccountType holds the account classification from sAMAccountType.
	SAMAccountType int64
	// InstanceType holds the flags from the instanceType directory attribute.
	InstanceType uint32
	// AdDateTime represents an Active Directory timestamp as a Go time value.
	AdDateTime time.Time
	// NTSecurityDescriptor holds the binary Windows security descriptor.
	NTSecurityDescriptor []byte
	// DCRole is the router's bitmask of services provided by a domain controller.
	DCRole = dcrouter.DCRole
)

// AdUser holds directory identifiers, Unix account fields, and Windows metadata
// for a user. NTSD is optional.
type AdUser struct {
	SAM         string
	DN          LdapDN
	SID         SID
	UID         uint32
	GID         uint32
	DisplayName string
	Home        string
	Shell       string
	UAC         UserAccountControl
	WhenChanged AdDateTime
	NTSD        *NTSecurityDescriptor
}

// AdGroup holds directory and Unix identifiers for a group and the
// distinguished names of its members.
type AdGroup struct {
	SAM         string
	DN          LdapDN
	SID         SID
	GID         uint32
	Members     []LdapDN
	WhenChanged AdDateTime
}

// AdSubnet associates a CIDR string with a directory site name.
type AdSubnet struct {
	Site string
	CIDR string
}

// AdSite represents a directory site. Name-only results leave DN and Subnets unset.
type AdSite struct {
	Name    string
	DN      LdapDN
	Subnets []AdSubnet
}

// AdTrustedDomain holds a trusted domain's names, SID, trust direction and
// scope, and online status.
type AdTrustedDomain struct {
	Netbios   string
	DNS       string
	SID       SID
	TrustType string
	Inbound   bool
	Outbound  bool
	Forest    bool
	Online    bool
}

// AdOU identifies an organizational unit and records its last change time.
type AdOU struct {
	Name        string
	DN          LdapDN
	WhenChanged AdDateTime
}

// AdDC is the domain-layer representation of a discovered domain controller.
// It is intentionally decoupled from dcrouter internals so domain getters can
// expose stable caller-facing metadata.
type AdDC struct {
	FQDN      string
	IPs       []netip.Addr
	Roles     DCRole
	LocalSite bool
}

// ParseSID accepts either binary SID bytes ([]byte) or encoded LDAP SID bytes (string).
func ParseSID(value any) (SID, error) {
	switch v := value.(type) {
	case []byte:
		s := strings.TrimSpace(ldapattr.ExtractSID(string(v)))
		if s == "" {
			return "", errors.New("invalid SID bytes")
		}
		return SID(s), nil
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return "", errors.New("sid is empty")
		}
		if strings.HasPrefix(strings.ToUpper(s), "S-") {
			return SID(s), nil
		}
		decoded := strings.TrimSpace(ldapattr.ExtractSID(s))
		if decoded == "" {
			return "", errors.New("invalid SID string")
		}
		return SID(decoded), nil
	default:
		return "", fmt.Errorf("unsupported SID type %T", value)
	}
}

// ParseGUID decodes an Active Directory GUID from the first 16 bytes of raw.
// It rejects shorter input and ignores trailing bytes.
func ParseGUID(raw []byte) (GUID, error) {
	if len(raw) < 16 {
		return "", fmt.Errorf("guid requires 16 bytes, got %d", len(raw))
	}
	g := strings.TrimSpace(ldapattr.FormatGUID(raw[:16]))
	if g == "" {
		return "", errors.New("invalid GUID bytes")
	}
	return GUID(g), nil
}

// ParseGeneralizedTime parses LDAP timestamps in the supported Z or numeric
// UTC-offset forms and returns a UTC timestamp. Empty and unsupported forms
// return an error.
func ParseGeneralizedTime(value string) (AdDateTime, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return AdDateTime{}, errors.New("generalized time is empty")
	}

	formats := []string{
		"20060102150405Z",
		"20060102150405.0Z",
		"20060102150405.00Z",
		"20060102150405.000Z",
		"20060102150405-0700",
		"20060102150405.000-0700",
	}
	for _, f := range formats {
		if ts, err := time.Parse(f, v); err == nil {
			return AdDateTime(ts.UTC()), nil
		}
	}

	return AdDateTime{}, fmt.Errorf("unsupported generalized time format: %q", value)
}

// ParseFileTime parses a Windows FILETIME value (100ns ticks since 1601-01-01 UTC).
// Common LDAP sentinel values 0 and 9223372036854775807 are treated as zero time.
func ParseFileTime(value string) (AdDateTime, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return AdDateTime{}, errors.New("filetime is empty")
	}

	raw, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return AdDateTime{}, fmt.Errorf("invalid filetime value %q: %w", value, err)
	}
	if raw < 0 {
		return AdDateTime{}, errors.New("filetime must be non-negative")
	}
	if raw == 0 || raw == 9223372036854775807 {
		return AdDateTime{}, nil
	}

	const ticksPerSecond = int64(10000000)
	const windowsToUnixSeconds = int64(11644473600)

	sec := raw/ticksPerSecond - windowsToUnixSeconds
	nsec := (raw % ticksPerSecond) * 100
	return AdDateTime(time.Unix(sec, nsec).UTC()), nil
}
