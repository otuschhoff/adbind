package stracedecode

import (
	"slices"
	"testing"
)

func TestParseTrustDomEntries(t *testing.T) {
	t.Parallel()

	data := []byte("short\\line\n\none\\\\sid1\ntwo\\dns\\sid2\\type\\in\\out\\forest\\ok\\ignored\x00")
	want := []trustDomEntry{
		{Domain: "one", SID: "sid1"},
		{
			Domain: "two", DNSDomain: "dns", SID: "sid2", TrustType: "type",
			Inbound: "in", Outbound: "out", Forest: "forest", Status: "ok",
		},
	}
	if got := parseTrustDomEntries(data); !slices.Equal(got, want) {
		t.Errorf("parseTrustDomEntries() = %#v, want %#v", got, want)
	}
}
