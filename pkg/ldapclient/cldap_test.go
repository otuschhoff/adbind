package ldapclient

import (
	"encoding/hex"
	"fmt"
	"testing"
)

// Independently laid out MS-ADTS 6.3.1.9 EX response, not encoder output or a
// live capture. Compression offsets are relative to the netlogon value.
func cldapEXFixture(t testing.TB) []byte {
	t.Helper()
	data, err := hex.DecodeString(
		"17000000fd03000000112233445566778899aabbccddeeff" +
			"076578616d706c6507696e76616c696400c01803646331c018" +
			"074558414d504c450003444331000006536974652d4100c040" +
			"05000000ffffffff")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestCLDAPRejectsShortFixedFieldsRegardlessOfCapacity(t *testing.T) {
	for _, capacity := range []int{4, 4096} {
		t.Run(fmt.Sprintf("capacity=%d", capacity), func(t *testing.T) {
			data := make([]byte, 4, capacity)
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("truncated netlogon response panicked with capacity %d: %v", capacity, recovered)
				}
			}()
			response, err := parseNetlogonResponse(data)
			if err == nil || response != nil {
				t.Fatalf("truncated response succeeded with capacity %d: response=%+v err=%v", capacity, response, err)
			}
		})
	}
}

func TestCLDAPDecodesIndependentEXFixture(t *testing.T) {
	response, err := parseNetlogonResponse(cldapEXFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if response.Opcode != 23 || response.ForestName != "example.invalid" ||
		response.DnsDomainName != "example.invalid" || response.ComputerName != "dc1.example.invalid" ||
		response.DomainName != "EXAMPLE" || response.ServerSite != "Site-A" || response.ClientSite != "Site-A" {
		t.Fatalf("wrong EX field layout: %+v", response)
	}
}
