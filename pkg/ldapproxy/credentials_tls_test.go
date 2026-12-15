package ldapproxy

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/ldap/v3"
)

func TestCredentialsActualTLSFailureDoesNotFallbackOrSubmitPassword(t *testing.T) {
	b, a, clock, _ := credentialFixture(t)
	var submissions atomic.Int32
	dc := ldaptest.Start(nil, t, "dc.example.test", func(packet *ber.Packet) []byte {
		if packet.Children[1].Tag == ldap.ApplicationBindRequest {
			submissions.Add(1)
			return ldaptest.Result(packet, ldap.ApplicationBindResponse, 0)
		}
		return nil
	})
	wrong := ldaptest.Start(nil, t, "other.example.test", func(*ber.Packet) []byte { return nil })
	trust := dc.Trust
	b.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) {
		return []bindCandidate{{dc: "dc.example.test", bind: func(ctx context.Context, identity, dn string, password []byte) (readSession, error) {
			session, err := ldapclient.BindProxyUser(ctx, nil, ldapclient.Config{Server: dc.URL, Trust: trust, Dialer: dc}, identity, dn, password)
			if err != nil {
				return nil, err
			}
			return session, nil
		}}}, 0, nil
	}
	if live := credentialBind(t, b, a, "user", "password"); live.code != 0 {
		t.Fatal("protected live Bind", live.code)
	}
	clock.advance(time.Minute)
	trust = wrong.Trust
	decision := credentialBind(t, b, a, "user", "password")
	if decision.code != 52 || decision.user != nil || submissions.Load() != 1 || b.CredentialSnapshot().Entries != 0 {
		t.Fatal("TLS failure was overridden or received password", decision.code, submissions.Load())
	}
}
