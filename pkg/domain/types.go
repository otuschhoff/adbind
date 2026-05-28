package domain

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

type SID string
type LdapDN string
type GUID string
type UserAccountControl uint32
type SAMAccountType int64
type InstanceType uint32
type AdDateTime time.Time
type NTSecurityDescriptor []byte

// AdDC is the domain-layer representation of a discovered domain controller.
// It is intentionally decoupled from dcrouter internals so domain getters can
// expose stable caller-facing metadata.
type AdDC struct {
	FQDN      string
	IPs       []netip.Addr
	Roles     dcrouter.DCRole
	LocalSite bool
}

// ParseSID accepts either binary SID bytes ([]byte) or encoded LDAP SID bytes (string).
func ParseSID(value any) (SID, error) {
	switch v := value.(type) {
	case []byte:
		s := strings.TrimSpace(ldapattr.ExtractSID(string(v)))
		if s == "" {
			return "", fmt.Errorf("invalid SID bytes")
		}
		return SID(s), nil
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return "", fmt.Errorf("sid is empty")
		}
		if strings.HasPrefix(strings.ToUpper(s), "S-") {
			return SID(s), nil
		}
		decoded := strings.TrimSpace(ldapattr.ExtractSID(s))
		if decoded == "" {
			return "", fmt.Errorf("invalid SID string")
		}
		return SID(decoded), nil
	default:
		return "", fmt.Errorf("unsupported SID type %T", value)
	}
}

func ParseGUID(raw []byte) (GUID, error) {
	if len(raw) < 16 {
		return "", fmt.Errorf("guid requires 16 bytes, got %d", len(raw))
	}
	g := strings.TrimSpace(ldapattr.FormatGUID(raw[:16]))
	if g == "" {
		return "", fmt.Errorf("invalid GUID bytes")
	}
	return GUID(g), nil
}

func ParseGeneralizedTime(value string) (AdDateTime, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return AdDateTime{}, fmt.Errorf("generalized time is empty")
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
