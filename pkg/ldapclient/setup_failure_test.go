package ldapclient

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
)

func TestADClientSetupFailurePreservesCauseAndDoesNotRetry(t *testing.T) {
	cause := errors.New("synthetic dial failure")
	var calls atomic.Int32
	config := Config{Server: "ldap://setup.invalid:389", AllowAnonymousRootBind: true,
		Dialer: dialFunc(func(context.Context, string, string) (net.Conn, error) {
			calls.Add(1)
			return nil, cause
		}),
	}
	client, err := NewADClientContext(t.Context(), config)
	if client != nil || !errors.Is(err, cause) || calls.Load() != 1 {
		t.Fatalf("setup=%v err=%v attempts=%d", client, err, calls.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	client, err = NewADClientContext(ctx, config)
	if client != nil || !errors.Is(err, context.Canceled) || calls.Load() != 1 {
		t.Fatalf("cancelled setup dialed: %v %v attempts=%d", client, err, calls.Load())
	}
}

func TestADClientPolicyFailureDoesNotDial(t *testing.T) {
	for _, config := range []Config{
		{Server: "unsupported://setup.invalid", AllowAnonymousRootBind: true},
		{Server: "ldap://setup.invalid", Protection: "invalid", AllowAnonymousRootBind: true},
		{Server: "ldap://setup.invalid", Protection: "gss_seal", AllowAnonymousRootBind: true},
		{Server: "ldap://setup.invalid", KerberosServiceSPN: "ldap/other.invalid@INVALID"},
		{Server: "ldap://setup.invalid", TLSRevocation: "invalid", AllowAnonymousRootBind: true},
	} {
		t.Run(config.Server+"/"+config.Protection+"/"+config.TLSRevocation+"/"+config.KerberosServiceSPN, func(t *testing.T) {
			var calls atomic.Int32
			config.Dialer = dialFunc(func(context.Context, string, string) (net.Conn, error) {
				calls.Add(1)
				return nil, errors.New("unexpected dial")
			})
			client, err := NewADClientContext(t.Context(), config)
			if client != nil || err == nil || calls.Load() != 0 {
				t.Fatalf("policy failure reached dial: %v %v attempts=%d", client, err, calls.Load())
			}
		})
	}
}

func TestTrustedSessionPreconditionsAndCancelledWait(t *testing.T) {
	for _, client := range []*ADClient{
		{}, {kerberosKeytab: "unused", kerberosPrincipal: "unused"},
	} {
		conn, base, err := client.openTrustedDomainSession("trusted.invalid")
		if conn != nil || base != "" || err == nil {
			t.Fatalf("incomplete trusted-session configuration accepted: %v %q %v", conn, base, err)
		}
	}
	client := &ADClient{}
	if _, err := client.waitForTrustedLDAPDC(" "); err == nil {
		t.Fatal("empty trusted domain accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	client.ctx = ctx
	host := "phase4-trusted-cancel.invalid"
	if dc, err := client.waitForTrustedLDAPDC(host); dc.FQDN != "" || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled trusted wait: %+v %v", dc, err)
	}
}
