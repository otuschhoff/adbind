package krb5

import (
	"context"
	"strings"
	"testing"

	"github.com/jcmturner/gofork/encoding/asn1"

	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/patype"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
	"github.com/otuschhoff/ldap/v3"
)

func hintForTest(t *testing.T, entries types.ETypeInfo2) *messages.KRBError {
	t.Helper()
	info, err := asn1.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	data, err := asn1.Marshal(types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: info}})
	if err != nil {
		t.Fatal(err)
	}
	return &messages.KRBError{ErrorCode: errorcode.KDC_ERR_PREAUTH_REQUIRED, EData: data}
}

func TestProvisioningRequiresExplicitBoundedAESHints(t *testing.T) {
	for _, test := range []struct {
		name    string
		entries types.ETypeInfo2
		valid   bool
	}{
		{"explicit AES", types.ETypeInfo2{{EType: 18, Salt: "REALMhostdedicated.realm"}}, true},
		{"explicit default parameters", types.ETypeInfo2{{EType: 18, Salt: "salt", S2KParams: []byte{0, 0, 16, 0}}}, true},
		{"no hints", nil, false},
		{"missing salt", types.ETypeInfo2{{EType: 18}}, false},
		{"RC4 only", types.ETypeInfo2{{EType: 23, Salt: "salt"}}, false},
		{"DES only", types.ETypeInfo2{{EType: 3, Salt: "salt"}}, false},
		{"AES128 only", types.ETypeInfo2{{EType: 17, Salt: "salt"}}, false},
		{"duplicate AES", types.ETypeInfo2{{EType: 18, Salt: "one"}, {EType: 18, Salt: "two"}}, false},
		{"oversize salt", types.ETypeInfo2{{EType: 18, Salt: strings.Repeat("a", 1025)}}, false},
		{"NUL salt", types.ETypeInfo2{{EType: 18, Salt: "a\x00b"}}, false},
		{"unbounded iterations", types.ETypeInfo2{{EType: 18, Salt: "salt", S2KParams: []byte{0, 0, 0, 0}}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := confirmedAESHint(hintForTest(t, test.entries)); (err == nil) != test.valid {
				t.Fatal("incorrect salt acceptance", err)
			}
		})
	}
	for _, hint := range []*messages.KRBError{
		nil,
		{ErrorCode: errorcode.KDC_ERR_PREAUTH_FAILED},
		{ErrorCode: errorcode.KDC_ERR_PREAUTH_REQUIRED, EData: []byte{1}},
		{ErrorCode: errorcode.KDC_ERR_PREAUTH_REQUIRED, EData: make([]byte, 65537)},
	} {
		if confirmedAESHint(hint) == nil {
			t.Fatal("invalid KDC proof accepted")
		}
	}
}

func TestProvisioningInvalidInputsNeverContactKDC(t *testing.T) {
	for _, account := range []string{"", "USER", "host/server$", "A$@ELSEWHERE", "A$\x00"} {
		if data, err := DeriveProvisioningKeytab(t.Context(), nil, account, "AD.EXAMPLE.COM", "dc.ad.example.com",
			1, make([]byte, 48)); err == nil || len(data) != 0 {
			t.Fatal("invalid principal accepted", account, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if data, err := DeriveProvisioningKeytab(ctx, nil, "ACCOUNT$", "AD.EXAMPLE.COM", "dc.ad.example.com", 1,
		make([]byte, 48)); err == nil || len(data) != 0 {
		t.Fatal("cancelled provisioning accepted")
	}
	for _, data := range [][]byte{nil, {1}, make([]byte, 65537)} {
		if ValidateProvisioningLDAP(t.Context(), nil, "ACCOUNT$", "AD.EXAMPLE.COM", "dc.ad.example.com", data,
			func(*ldap.Conn) error { return nil }) == nil {
			t.Fatal("invalid candidate accepted")
		}
	}
}
