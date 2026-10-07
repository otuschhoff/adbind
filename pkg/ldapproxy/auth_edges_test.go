package ldapproxy

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestAuthDistinctAddressesAndAliasesHaveOneDCVote(t *testing.T) {
	a := authFixture(t, "race")
	var submissions atomic.Int32
	first := candidateFixture("dc1", 0, 49, &submissions)
	first.id = "directory-server-guid"
	alias := candidateFixture("alias-dc1", 0, 0, &submissions)
	alias.id = first.id
	decision := a.race(context.Background(), "identity", "CN=user", []byte("test"), []bindCandidate{first, alias}, func() {})
	finishBind(t, decision)
	if decision.code != 49 || submissions.Load() != 1 || a.snapshot().Selected != 1 {
		t.Fatal("an alias/IP added a password or vote", decision.code, submissions.Load(), a.snapshot())
	}
}

func TestAuthPolicyRejectionsUseSafeReasonsNotDiagnostics(t *testing.T) {
	for index, code := range []string{"unrecognized", "525", "52e", "530", "532", "533", "701", "773", "775"} {
		err := ldap.NewError(49, errors.New("AcceptSecurityContext error, data "+code+", v2580 unsafe-secret"))
		if got := credentialReason(err); got != index || !credentialRejection(err) {
			t.Fatal("AD rejection was misclassified", index, got)
		}
	}
	for _, code := range []uint16{10, 32, 48, 50, 51, 52, 53, 80} {
		if credentialRejection(ldap.NewError(code, errors.New("data 775"))) {
			t.Fatal("operational/security/authorization result became a negative vote", code)
		}
	}
}
