package uuid

import "testing"

func TestUUIDNilAndRoundTrip(t *testing.T) {
	t.Parallel()

	var nilUUID *UUID
	if got := nilUUID.String(); got != "00000000-0000-0000-0000-000000000000" {
		t.Fatalf("nil UUID.String() = %q, want zero UUID", got)
	}

	const sample = "d99e6e74-fc88-11d0-b498-00a0c90312f3"
	parsed, err := Parse("{" + sample + "}")
	if err != nil {
		t.Fatalf("Parse({%s}) error: %v", sample, err)
	}
	if got := parsed.String(); got != sample {
		t.Fatalf("parsed.String() = %q, want %q", got, sample)
	}

	raw := parsed.EncodeBinary()
	var decoded UUID
	if err := decoded.DecodeBinary(raw); err != nil {
		t.Fatalf("DecodeBinary error: %v", err)
	}
	if !parsed.Equals(&decoded) {
		t.Fatalf("DecodeBinary mismatch: got %s, want %s", decoded.String(), parsed.String())
	}
}
