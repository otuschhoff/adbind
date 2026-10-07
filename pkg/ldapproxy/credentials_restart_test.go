package ldapproxy

import (
	"context"
	"io"
	"testing"
	"time"
)

func TestCredentialsRestartNeverRestoresPasswordOrAge(t *testing.T) {
	old, auth, clock, _ := credentialFixture(t)
	live := credentialBind(t, old, auth, "user", "password")
	clock.advance(time.Minute)
	old.Close()
	if live.user.credential.valid() {
		t.Fatal("shutdown retained credential authority")
	}
	restarted, next, _, _ := credentialFixture(t)
	restarted.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) {
		return []bindCandidate{{dc: "dc1", bind: func(context.Context, string, string, []byte) (readSession, error) {
			return nil, io.EOF
		}}}, 0, nil
	}
	decision := credentialBind(t, restarted, next, "user", "password")
	if decision.code != 52 || decision.user != nil || restarted.CredentialSnapshot().Entries != 0 {
		t.Fatal("restart restored/renewed credentials or manufactured outage success")
	}
}
