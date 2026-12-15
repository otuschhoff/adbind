package ldapclient

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/ldap/v3"
)

func TestPagingWireFailureAndCancellationPreserveSharedSession(t *testing.T) {
	contractHostTrust(t)
	for _, scenario := range []string{"busy", "cancel"} {
		t.Run(scenario, func(t *testing.T) {
			var calls atomic.Int32
			entered := make(chan struct{}, 1)
			client := contractReadClient(t, func(packet *ber.Packet) []byte {
				call := calls.Add(1)
				if call == 1 {
					page := ldap.NewControlPaging(2)
					page.SetCookie([]byte("next"))
					if len(packet.Children) != 3 || len(packet.Children[2].Children) != 2 {
						t.Error("critical caller control did not reach the wire")
					}
					return ldaptest.SearchWithControls(packet, []ldap.Control{page}, ldap.NewEntry("CN=partial,"+contractBaseDN, nil))
				}
				if call == 2 {
					entered <- struct{}{}
					if scenario == "cancel" {
						return nil
					}
					return ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultBusy)
				}
				return ldaptest.Search(packet)
			})
			request := contractRequest()
			control := ldap.NewControlString("1.2.840.113556.1.4.417", true, "")
			request.Controls = []ldap.Control{control}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				entries, err := client.WithContext(ctx).SearchWithPaging(request)
				if entries != nil {
					t.Error("failed paged search returned partial entries")
				}
				done <- err
			}()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("paging did not reach second page")
			}
			if scenario == "cancel" {
				cancel()
			}
			select {
			case err := <-done:
				if scenario == "cancel" && !errors.Is(err, context.Canceled) ||
					scenario == "busy" && !ldap.IsErrorWithCode(err, ldap.LDAPResultBusy) {
					t.Fatalf("paging failure lost: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("paging cancellation failed to drain")
			}
			if len(request.Controls) != 1 || request.Controls[0] != control || client.conn.IsClosing() {
				t.Fatal("paging mutated caller state or closed the shared connection")
			}
			if _, err := client.WithContext(t.Context()).Search(contractRequest()); err != nil || calls.Load() != 3 {
				t.Fatalf("unrelated search did not survive: %v calls=%d", err, calls.Load())
			}
		})
	}
}

func TestADClientSearchRejectsNilRequest(t *testing.T) {
	if result, err := (&ADClient{}).Search(nil); result != nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultProtocolError) {
		t.Fatalf("nil request reached unconfigured transport: %+v %v", result, err)
	}
}
