package ldapread

import (
	"bytes"
	"testing"
)

func TestWireSearchRequestCopiesInput(t *testing.T) {
	t.Parallel()
	request := SearchRequest{
		Attributes: []string{"cn"},
		Controls:   []SearchControl{{OID: "1.2.3.4", Criticality: true, Value: []byte{0, 0xff}}},
	}
	wire, err := WireSearchRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	request.Attributes[0] = "uid"
	request.Controls[0].Criticality = false
	request.Controls[0].Value[0] = 7
	fields := wire.Controls[0].Encode().Children
	if wire.Attributes[0] != "cn" || len(fields) != 3 || fields[1].Value != true ||
		!bytes.Equal(fields[2].Data.Bytes(), []byte{0, 0xff}) {
		t.Fatal("converted request aliases caller input")
	}
}
