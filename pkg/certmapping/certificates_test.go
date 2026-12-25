package certmapping

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/internal/testcert"
)

func certificateDER(t testing.TB) []byte {
	t.Helper()
	return testcert.NewAuthority(t, nil).Certificate.Raw
}

func certificateRecord(der []byte, index int) Record {
	return Record{Name: fmt.Sprintf("user-%d", index), OwnerDN: fmt.Sprintf("CN=user-%d,DC=example,DC=test", index), Certificates: [][]byte{der}}
}

func TestCertificateRepresentationNotAuthentication(t *testing.T) {
	der := certificateDER(t)
	// A self-signed CA is deliberately accepted as a representation; this API
	// does not evaluate trust, EKU, expiry or whether a certificate can log in.
	if err := ValidateDER(der); err != nil {
		t.Fatal(err)
	}
	for _, input := range [][]byte{nil, {}, []byte("PEM is not DER"), append(bytes.Clone(der), 0), der[:len(der)-1]} {
		if err := ValidateDER(input); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	}
	if err := ValidateDER(make([]byte, MaxDER+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
}

func TestCertificateInventoryValidationAndDetachment(t *testing.T) {
	der, other := certificateDER(t), certificateDER(t)
	record := certificateRecord(der, 0)
	record.Certificates = append(record.Certificates, other)
	result, err := Validate([]Record{record})
	if err != nil || len(result) != 1 || len(result[0].Certificates) != 2 {
		t.Fatal(result, err)
	}
	record.Certificates[0][0] ^= 1
	if bytes.Equal(result[0].Certificates[0], record.Certificates[0]) || bytes.Equal(result[0].Certificates[1], record.Certificates[0]) {
		t.Fatal("source DER aliased")
	}
	for _, mode := range []string{"empty-name", "qualified-name", "control", "utf8", "name-limit", "empty-dn", "invalid-dn", "dn-limit", "empty-certs", "invalid-cert", "duplicate-cert", "cert-count", "duplicate-dn", "equivalent-dn", "duplicate-name", "byte-limit", "record-limit"} {
		t.Run(mode, func(t *testing.T) {
			first := certificateRecord(other, 0)
			records := []Record{first}
			want := ErrInvalid
			switch mode {
			case "empty-name":
				records[0].Name = ""
			case "qualified-name":
				records[0].Name = "EXAMPLE\\user"
			case "control":
				records[0].Name = "user\x00"
			case "utf8":
				records[0].Name = "\xff"
			case "name-limit":
				records[0].Name = strings.Repeat("x", MaxName+1)
			case "empty-dn":
				records[0].OwnerDN = ""
			case "invalid-dn":
				records[0].OwnerDN = "broken"
			case "dn-limit":
				records[0].OwnerDN = "CN=" + strings.Repeat("x", 4096) + ",DC=test"
			case "empty-certs":
				records[0].Certificates = nil
			case "invalid-cert":
				records[0].Certificates = [][]byte{{1, 2, 3}}
			case "duplicate-cert":
				records[0].Certificates = [][]byte{other, other}
			case "cert-count":
				records[0].Certificates = make([][]byte, MaxCertificates+1)
				want = ErrTooLarge
			case "duplicate-dn":
				second := certificateRecord(other, 1)
				second.OwnerDN = "cn=USER-0,dc=EXAMPLE,dc=TEST"
				records = append(records, second)
			case "equivalent-dn":
				records[0].OwnerDN = "CN=u+UID=7,DC=example,DC=test"
				second := certificateRecord(other, 1)
				second.OwnerDN = "uid=7+cn=U,dc=example,dc=test"
				records = append(records, second)
			case "duplicate-name":
				second := certificateRecord(other, 1)
				second.Name = "USER-0"
				records = append(records, second)
			case "byte-limit":
				records[0].Certificates = [][]byte{make([]byte, MaxBytes)}
				want = ErrTooLarge
			case "record-limit":
				records = make([]Record, MaxRecords+1)
				want = ErrTooLarge
			}
			if result, err := Validate(records); !errors.Is(err, want) || result != nil {
				t.Fatal("invalid inventory accepted/partially projected", len(result), err, want)
			}
		})
	}
	if result, err := Validate(nil); err != nil || len(result) != 0 {
		t.Fatal(result, err)
	}
	shared := []Record{certificateRecord(other, 0), certificateRecord(other, 1)}
	if result, err := Validate(shared); err != nil || len(result) != 2 {
		t.Fatal("shared certificate is a valid list, not a duplicate record", result, err)
	}
	shared[1].Name = shared[0].Name
	shared[1].OwnerDN = "CN=user-0,DC=other,DC=test"
	if _, err := Validate(shared); err != nil {
		t.Fatal("same local name in distinct domains", err)
	}
}

func FuzzCertificateDER(f *testing.F) {
	f.Add(certificateDER(f))
	f.Add([]byte{0x30, 0})
	f.Add([]byte("-----BEGIN CERTIFICATE-----"))
	f.Fuzz(func(t *testing.T, der []byte) {
		err := ValidateDER(der)
		if err == nil && (len(der) == 0 || len(der) > MaxDER) {
			t.Fatal("unbounded valid DER")
		}
	})
}

func TestValidateRejectsControlCharsInOwnerDN(t *testing.T) {
	der := certificateDER(t)
	for _, dn := range []string{
		"CN=alice\t,DC=example,DC=test",
		"CN=alice\x1b,DC=example,DC=test",
		"CN=alice\x7f,DC=example,DC=test",
	} {
		if _, err := Validate([]Record{{Name: "alice", OwnerDN: dn, Certificates: [][]byte{der}}}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Validate(OwnerDN=%q) = %v, want ErrInvalid", dn, err)
		}
	}
}
