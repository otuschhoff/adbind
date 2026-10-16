package certmapping

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/otuschhoff/adbind/internal/testcert"
)

func TestCertificateExactWorkingSetAndPerOwnerLimits(t *testing.T) {
	der := testcert.DER(t, MaxDER)
	if err := ValidateDER(der); err != nil {
		t.Fatal("original inclusive DER ceiling", err)
	}
	if err := ValidateDER(testcert.DER(t, MaxDER+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatal("original DER ceiling+1", err)
	}
	var records []Record
	for owner := range 4 {
		record := Record{Name: fmt.Sprintf("u-%d", owner), OwnerDN: fmt.Sprintf("CN=u-%d,DC=example,DC=test", owner)}
		for index := range MaxCertificates {
			value := bytes.Clone(der)
			value[len(value)-1] ^= byte(index)
			record.Certificates = append(record.Certificates, value)
		}
		records = append(records, record)
	}
	total := 0
	for _, record := range records {
		total += record.AccountedBytes()
	}
	last := Record{Name: "u-4", OwnerDN: "CN=u-4,DC=example,DC=test"}
	for index := range 3 {
		value := bytes.Clone(der)
		value[len(value)-1] ^= byte(index)
		last.Certificates = append(last.Certificates, value)
	}
	remainder := MaxBytes - total - last.AccountedBytes() - 24
	last.Certificates = append(last.Certificates, testcert.DER(t, remainder))
	records = append(records, last)
	if total+last.AccountedBytes() != MaxBytes {
		t.Fatal("not exact model byte ceiling", total+last.AccountedBytes())
	}
	if result, err := Validate(records); err != nil || len(result) != 5 {
		t.Fatal("exact model byte ceiling refused", len(result), err)
	}
	records[4].Certificates[3] = testcert.DER(t, remainder+1)
	if _, err := Validate(records); !errors.Is(err, ErrTooLarge) {
		t.Fatal("byte ceiling+1 accepted", err)
	}
	records[0].Certificates = append(records[0].Certificates, testcert.DER(t, 0))
	if _, err := Validate(records[:1]); !errors.Is(err, ErrTooLarge) {
		t.Fatal("17 certificates per owner accepted", err)
	}
	if _, err := Validate(make([]Record, MaxRecords+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatal("record ceiling+1 accepted", err)
	}
}
