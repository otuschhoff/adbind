package krb5

import (
	"bufio"
	"bytes"
	"testing"

	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

func TestExtractRealmFromKRBRequest_ASReq(t *testing.T) {
	req := messages.ASReq{
		KDCReqFields: messages.KDCReqFields{
			PVNO:    5,
			MsgType: 10,
			ReqBody: messages.KDCReqBody{
				Realm: "EXAMPLE.COM",
				CName: types.PrincipalName{NameType: 1, NameString: []string{"user"}},
				SName: types.PrincipalName{NameType: 2, NameString: []string{"krbtgt", "EXAMPLE.COM"}},
				Nonce: 1,
				EType: []int32{18},
			},
		},
	}

	payload, err := req.Marshal()
	if err != nil {
		t.Fatalf("marshal ASReq failed: %v", err)
	}

	realm, reqType, err := extractRealmFromKRBRequest(payload)
	if err != nil {
		t.Fatalf("extractRealmFromKRBRequest failed: %v", err)
	}
	if realm != "EXAMPLE.COM" {
		t.Fatalf("expected realm EXAMPLE.COM, got %s", realm)
	}
	if reqType != "AS-REQ" {
		t.Fatalf("expected reqType AS-REQ, got %s", reqType)
	}
}

func TestExtractRealmFromKRBRequest_TGSReq(t *testing.T) {
	req := messages.TGSReq{
		KDCReqFields: messages.KDCReqFields{
			PVNO:    5,
			MsgType: 12,
			ReqBody: messages.KDCReqBody{
				Realm: "TRUSTED.EXAMPLE.NET",
				CName: types.PrincipalName{NameType: 1, NameString: []string{"user"}},
				SName: types.PrincipalName{NameType: 2, NameString: []string{"host", "srv.trusted.example.net"}},
				Nonce: 2,
				EType: []int32{18},
			},
		},
	}

	payload, err := req.Marshal()
	if err != nil {
		t.Fatalf("marshal TGSReq failed: %v", err)
	}

	realm, reqType, err := extractRealmFromKRBRequest(payload)
	if err != nil {
		t.Fatalf("extractRealmFromKRBRequest failed: %v", err)
	}
	if realm != "TRUSTED.EXAMPLE.NET" {
		t.Fatalf("expected realm TRUSTED.EXAMPLE.NET, got %s", realm)
	}
	if reqType != "TGS-REQ" {
		t.Fatalf("expected reqType TGS-REQ, got %s", reqType)
	}
}

func TestTCPFrameHelpers(t *testing.T) {
	payload := []byte{0x01, 0x02, 0x03, 0x04, 0x05}
	buf := &bytes.Buffer{}

	if err := writeTCPFrame(buf, payload); err != nil {
		t.Fatalf("writeTCPFrame failed: %v", err)
	}

	decoded, err := readTCPFrame(bufio.NewReader(buf))
	if err != nil {
		t.Fatalf("readTCPFrame failed: %v", err)
	}

	if !bytes.Equal(decoded, payload) {
		t.Fatalf("decoded payload mismatch: expected %v, got %v", payload, decoded)
	}
}
