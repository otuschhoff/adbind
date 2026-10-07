package ldapclient

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

func TestProxyUserBindVerifiedTLSExactPasswordAndRetainedSearch(t *testing.T) {
	var binds, searches atomic.Int32
	server := ldaptest.Start(t, "dc.example.test", func(packet *ber.Packet) []byte {
		switch packet.Children[1].Tag {
		case ldap.ApplicationBindRequest:
			_, password, err := ldaptest.BindPassword(packet)
			if err != nil || string(password) != "  exact Fixture Password  " {
				t.Error("password was trimmed or normalized")
			}
			binds.Add(1)
			return ldaptest.Result(packet, ldap.ApplicationBindResponse, 0)
		case ldap.ApplicationSearchRequest:
			searches.Add(1)
			return ldaptest.Search(packet, ldap.NewEntry("CN=user,DC=example,DC=test", map[string][]string{"cn": {"user"}}))
		}
		return nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	user, err := BindProxyUser(ctx, Config{Server: server.URL, Trust: server.Trust, Dialer: server, Protection: "gss_seal"},
		"canonical-user", "CN=user,DC=example,DC=test", []byte("  exact Fixture Password  "))
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer user.Close()
	for range 2 {
		result, err := user.Search(context.Background(), ldap.NewSearchRequest("CN=user,DC=example,DC=test", ldap.ScopeBaseObject,
			ldap.NeverDerefAliases, 1, 1, false, "(objectClass=*)", []string{"cn"}, nil))
		if err != nil || len(result.Entries) != 1 || user.IsMachine() || !user.Current() {
			t.Fatal("winner did not detach from attempt cancellation", result, err)
		}
	}
	if binds.Load() != 1 || searches.Load() != 2 || server.PlainOperations.Load() != 0 {
		t.Fatal("retained session repeated password or downgraded TLS")
	}
	user.Close()
	if user.Current() {
		t.Fatal("closed user session stayed eligible")
	}
}

func TestProxyUserBindProtectionAndMalformedRepliesAreOperational(t *testing.T) {
	for _, test := range []string{"trust", "malformed", "referral", "busy", "rejection"} {
		t.Run(test, func(t *testing.T) {
			var binds atomic.Int32
			server := ldaptest.Start(t, "dc.example.test", func(packet *ber.Packet) []byte {
				binds.Add(1)
				switch test {
				case "malformed":
					return []byte{0x30, 5, 2, 1, 1, 0x61, 0}
				case "referral":
					return ldaptest.Result(packet, ldap.ApplicationBindResponse, 10)
				case "busy":
					return ldaptest.Result(packet, ldap.ApplicationBindResponse, 51)
				case "rejection":
					return ldaptest.Result(packet, ldap.ApplicationBindResponse, 49)
				}
				return nil
			})
			trust := server.Trust
			if test == "trust" {
				var err error
				trust, err = ldaptransport.NewTrustFromPEM(ldaptransport.Policy{}, testcert.NewAuthority(t, nil).PEM())
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			user, err := BindProxyUser(ctx, Config{Server: server.URL, Trust: trust, Dialer: server}, "identity", "CN=user", []byte("synthetic"))
			if user != nil || err == nil {
				t.Fatal("failed security/protocol Bind succeeded", user, err)
			}
			if ldap.IsErrorWithCode(err, 49) != (test == "rejection") {
				t.Fatal("operational failure became credential rejection", err)
			}
			if test == "trust" && (!errors.Is(err, ldaptransport.ErrProtection) || binds.Load() != 0) {
				t.Fatal("credentials escaped before trust verification", err, binds.Load())
			}
			if test != "trust" && binds.Load() != 1 {
				t.Fatal("failed Bind retried its password", binds.Load())
			}
		})
	}
}

func TestProxyUserBindCancellationClosesHungConnection(t *testing.T) {
	submitted := make(chan struct{})
	server := ldaptest.Start(t, "dc.example.test", func(*ber.Packet) []byte { close(submitted); return nil })
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := BindProxyUser(ctx, Config{Server: server.URL, Trust: server.Trust, Dialer: server}, "identity", "CN=user", []byte("synthetic"))
		result <- err
	}()
	select {
	case <-submitted:
	case <-time.After(time.Second):
		t.Fatal("password not submitted")
	}
	start := time.Now()
	cancel()
	select {
	case err := <-result:
		if err == nil || time.Since(start) > time.Second {
			t.Fatal("canceled Bind did not drain", err)
		}
	case <-time.After(time.Second):
		t.Fatal("hung Bind ignored cancellation")
	}
}
