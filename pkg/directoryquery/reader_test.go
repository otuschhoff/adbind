package directoryquery

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

func TestSourceMetadataAndExactNamingContext(t *testing.T) {
	base, err := ldap.ParseDN("DC=example,DC=test")
	if err != nil {
		t.Fatal(err)
	}
	profile := Profile{Class: "ipService", ClassOID: "1.3.6.1.1.1.2.3"}
	for _, mode := range []string{"valid", "nil-entry", "nil-base", "child", "bad-dn", "long-dn", "missing-class", "duplicate-attribute", "nil-attribute", "ranged", "bad-guid", "zero-guid", "zero-usn", "bad-usn", "missing-usn"} {
		t.Run(mode, func(t *testing.T) {
			entry := ldap.NewEntry("CN=svc,OU=DB,DC=example,DC=test", map[string][]string{
				"objectClass": {"ipService"}, "objectGUID": {"0123456789abcdef"}, "cn": {"svc"}, "uSNChanged": {"1"},
			})
			actualBase := base
			switch mode {
			case "nil-entry":
				entry = nil
			case "nil-base":
				actualBase = nil
			case "child":
				entry.DN = "CN=svc,DC=child,DC=example,DC=test"
			case "bad-dn":
				entry.DN = "broken"
			case "long-dn":
				entry.DN = strings.Repeat("OU=a,", MaxDNBytes/5+1) + "DC=example,DC=test"
			case "missing-class":
				entry.GetEqualFoldAttributeValues("objectClass")[0] = "unknown"
			case "duplicate-attribute":
				entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "CN", Values: []string{"other"}})
			case "nil-attribute":
				entry.Attributes = append(entry.Attributes, nil)
			case "ranged":
				entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "cn;range=0-9", Values: []string{"partial"}})
			case "bad-guid", "zero-guid":
				value := []byte("short")
				if mode == "zero-guid" {
					value = make([]byte, 16)
				}
				for _, attribute := range entry.Attributes {
					if strings.EqualFold(attribute.Name, "objectGUID") {
						attribute.Values = []string{string(value)}
						attribute.ByteValues = [][]byte{value}
					}
				}
			case "zero-usn":
				entry.GetEqualFoldAttributeValues("uSNChanged")[0] = "0"
			case "bad-usn":
				entry.GetEqualFoldAttributeValues("uSNChanged")[0] = "invalid"
			case "missing-usn":
				entry.GetEqualFoldAttributeValues("uSNChanged")[0] = ""
			}
			id, err := ValidateEntry(entry, actualBase, profile)
			switch mode {
			case "valid":
				if err != nil || id.DN == "" || id.GUID != "30313233343536373839616263646566" || id.USN != "1" {
					t.Fatal(id, err)
				}
			default:
				want := ldapattr.ErrInvalidMapping
				if mode == "missing-usn" {
					want = ldapattr.ErrMissingMapping
				}
				if !errors.Is(err, want) {
					t.Fatal("corrupt source metadata accepted or misclassified", id, err)
				}
			}
		})
	}
}

func TestSchemaAndCensusRejectMissingOwners(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := VerifySchema(ctx, nil, Profile{}); !errors.Is(err, ErrSchema) {
		t.Fatal(err)
	}
	if records, err := Read[string](t.Context(), nil, nil, "DC=example,DC=test", Profile{}, nil); records != nil || err == nil {
		t.Fatal(records, err)
	}
}

func TestValidateBase(t *testing.T) {
	t.Parallel()

	const domainRoot = "DC=example,DC=test"
	const boundedPrefix = "OU="
	const boundedSuffix = "," + domainRoot
	bounded := boundedPrefix + strings.Repeat("x", MaxDNBytes-len(boundedPrefix)-len(boundedSuffix)) + boundedSuffix
	for _, tc := range []struct {
		name, base, domain string
		valid              bool
	}{
		{name: "root", base: domainRoot, domain: " Example.Test. ", valid: true},
		{name: "descendant", base: "OU=Services," + domainRoot, domain: "example.test", valid: true},
		{name: "exact DN byte limit", base: bounded, domain: "example.test", valid: true},
		{name: "beyond DN byte limit", base: "OU=y," + bounded, domain: "example.test"},
		{name: "nested naming context", base: "DC=child," + domainRoot, domain: "example.test"},
		{name: "different domain", base: domainRoot, domain: "example.invalid"},
		{name: "invalid DNS labels", base: domainRoot, domain: "example..test"},
		{name: "literal line break", base: "OU=bad\n," + domainRoot, domain: "example.test"},
		{name: "escape control char", base: "OU=bad\x1b," + domainRoot, domain: "example.test"},
		{name: "tab control char", base: "OU=bad\t," + domainRoot, domain: "example.test"},
		{name: "empty base", domain: "example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateBase(tc.base, tc.domain); (err == nil) != tc.valid {
				t.Fatalf("ValidateBase error = %v; want valid = %t", err, tc.valid)
			}
		})
	}
}
