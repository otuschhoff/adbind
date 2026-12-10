package syntax_test

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/syntax"
)

func TestExtendedFormattersAndFormatRawBytes(t *testing.T) {
	t.Parallel()

	if name, ok := syntax.DecodeCountryCode(276); !ok || name != "Germany" {
		t.Fatalf("DecodeCountryCode(276) = (%q, %v)", name, ok)
	}
	if name, ok := syntax.DecodeCountryCode(840); !ok || name != "United States" {
		t.Fatalf("DecodeCountryCode(840) = (%q, %v)", name, ok)
	}
	if _, ok := syntax.DecodeCountryCode(99999); ok {
		t.Fatal("unknown countryCode matched")
	}

	if name, ok := syntax.DecodeRecipientDisplayType(0x40000000); !ok || name != "ACLableMailboxUser" {
		t.Fatalf("DecodeRecipientDisplayType(0x40000000) = (%q, %v)", name, ok)
	}
	if name, ok := syntax.DecodeRecipientDisplayType(-1073741818); !ok || name != "ACLableSyncedMailboxUser" {
		t.Fatalf("DecodeRecipientDisplayType(-1073741818) = (%q, %v)", name, ok)
	}

	if got := syntax.DecodeTextMessagingState(302120705); !strings.Contains(got, "SMS disabled") {
		t.Fatalf("DecodeTextMessagingState = %q", got)
	}

	if got := syntax.GroupCategoryLabel(0x80000002); got != "SECURITY" {
		t.Fatalf("GroupCategoryLabel(security) = %q", got)
	}
	if got := syntax.GroupCategoryLabel(0x00000002); got != "DISTRIBUTION" {
		t.Fatalf("GroupCategoryLabel(dist) = %q", got)
	}

	// GroupType with DISTRIBUTION and unknown bit remainder.
	if got := syntax.FormatGroupType(0x00000102); !strings.Contains(got, "ACCOUNT_GROUP") || !strings.Contains(got, "DISTRIBUTION") || !strings.Contains(got, "0x100") {
		t.Fatalf("FormatGroupType(0x00000102) = %q", got)
	}
	// SystemFlags with unknown bit remainder.
	if got := syntax.FormatSystemFlags(0x80000080); !strings.Contains(got, "DISALLOW_DELETE") || !strings.Contains(got, "0x80") {
		t.Fatalf("FormatSystemFlags(0x80000080) = %q", got)
	}

	// FormatAttributeValue integration.
	for _, tc := range []struct {
		attr string
		raw  []byte
		want string
	}{
		{"countryCode", []byte("276"), "276 (Germany)"},
		{"msExchRecipientDisplayType", []byte("-2147483642"), "SyncedMailboxUser"},
		{"msExchTextMessagingState", []byte("302120705"), "SMS disabled"},
		{"groupType", []byte("2"), "DISTRIBUTION"},
		{"systemFlags", []byte("-2147483520"), "0x80"},
	} {
		got, ok := syntax.FormatAttributeValue(tc.attr, tc.raw)
		if !ok || !strings.Contains(got, tc.want) {
			t.Errorf("FormatAttributeValue(%q, %q) = (%q, %v), want substring %q", tc.attr, tc.raw, got, ok, tc.want)
		}
	}

	// FormatRawBytes: printable UTF-8, short binary <= 32B, large binary > 32B.
	if got := syntax.FormatRawBytes([]byte("hello\tworld")); got != "hello\tworld" {
		t.Fatalf("FormatRawBytes(printable) = %q", got)
	}
	if got := syntax.FormatRawBytes([]byte{0xde, 0xad, 0xbe, 0xef}); got != "0xdeadbeef" {
		t.Fatalf("FormatRawBytes(short binary) = %q", got)
	}
	if got := syntax.FormatRawBytes(bytes.Repeat([]byte{0x01}, 40)); got != "<binary: 40 bytes>" {
		t.Fatalf("FormatRawBytes(large binary) = %q", got)
	}

	// LookupSAMAccountType and DecodeGroupTypeLabels.
	if name, ok := syntax.LookupSAMAccountType(syntax.SAMUserObject); !ok || name != "SAM_USER_OBJECT" {
		t.Fatalf("LookupSAMAccountType(user) = (%q, %v)", name, ok)
	}
	if _, ok := syntax.LookupSAMAccountType(0xdeadbeef); ok {
		t.Fatal("LookupSAMAccountType(unknown) returned ok=true")
	}
	if labels := syntax.DecodeGroupTypeLabels(syntax.GroupTypeAccountGlobal | syntax.GroupTypeSecurityEnabled); !reflect.DeepEqual(labels, []string{"GLOBAL", "SECURITY"}) {
		t.Fatalf("DecodeGroupTypeLabels(global security) = %v", labels)
	}
	if labels := syntax.DecodeGroupTypeLabels(syntax.GroupTypeUniversal); !reflect.DeepEqual(labels, []string{"UNIVERSAL", "DISTRIBUTION"}) {
		t.Fatalf("DecodeGroupTypeLabels(universal distribution) = %v", labels)
	}
}
