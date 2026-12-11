package adtls_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/otuschhoff/adbind/ad/adtls"
)

func TestParseCASelectorLists(t *testing.T) {
	t.Parallel()

	sumA := sha256.Sum256([]byte("cert-a"))
	sumB := sha256.Sum256([]byte("spki-b"))
	hexA := hex.EncodeToString(sumA[:])
	hexB := hex.EncodeToString(sumB[:])

	allow, deny, err := adtls.ParseCASelectorLists(
		[]string{hexA},
		[]string{hexA[:32] + ":" + hexA[32:]},
		[]string{hexB},
		[]string{" " + hexB + " "},
	)
	if err != nil {
		t.Fatalf("ParseCASelectorLists: %v", err)
	}
	if len(allow) != 2 || allow[0].Kind != adtls.CACertificateSHA256 || allow[1].Kind != adtls.CASPKISHA256 {
		t.Fatalf("unexpected allow selectors: %+v", allow)
	}
	if len(deny) != 2 || deny[0].Kind != adtls.CACertificateSHA256 || deny[1].Kind != adtls.CASPKISHA256 {
		t.Fatalf("unexpected deny selectors: %+v", deny)
	}

	if _, _, err := adtls.ParseCASelectorLists([]string{"not-hex"}, nil, nil, nil); err == nil {
		t.Fatal("expected invalid digest to fail")
	}
	if _, _, err := adtls.ParseCASelectorLists(nil, nil, nil, []string{"deadbeef"}); err == nil {
		t.Fatal("expected short digest to fail")
	}
}
