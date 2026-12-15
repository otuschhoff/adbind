package adclient_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/ldap/v3"
)

func facadeMutation(operation adclient.MutationOperation) adclient.MutationRequest {
	request := adclient.MutationRequest{Operation: operation, DN: "CN=fixture,DC=example,DC=test"}
	attribute := adclient.MutationAttribute{Name: "member", Values: [][]byte{{0, 0xff, 0x80}}}
	switch operation {
	case adclient.MutationAdd:
		request.Attributes = []adclient.MutationAttribute{attribute}
	case adclient.MutationModify:
		request.Changes = []adclient.MutationChange{{Operation: adclient.MutationAddValues, Attribute: attribute}}
	case adclient.MutationDelete:
		// Delete carries only the DN.
	case adclient.MutationModifyDN:
		request.NewRDN = "CN=renamed"
		request.DeleteOldRDN = true
	}
	return request
}

func mutationFacade(t *testing.T, protection string, edit func(*adclient.Options)) (*adclient.Client, *broker, *brokerPeer) {
	t.Helper()
	b, peer := newBroker(t), newBrokerPeer(t, protection)
	peer.mutationReply = func(id int64, request *ber.Packet) []byte {
		return brokerMessage(id, request.Children[1].Tag+1, 0, "")
	}
	client, _ := brokerClient(t, b, peer, func(options *adclient.Options) {
		options.Endpoint = &adclient.Endpoint{Hostname: "dc.example.test", Port: 1389, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}
		options.EnableMutations = true
		if edit != nil {
			edit(options)
		}
	})
	return client, b, peer
}

func TestMutationFacadeEnablementAndInvalidAdmission(t *testing.T) {
	b, peer := newBroker(t), newBrokerPeer(t, "gss_seal")
	for _, edit := range []func(*adclient.Options){
		func(options *adclient.Options) { options.Endpoint = nil },
		func(options *adclient.Options) {
			options.Authentication = nil
			options.Credentials = new(kerberos.Credentials)
		},
	} {
		options := adclient.Options{Endpoint: &adclient.Endpoint{Hostname: "dc.example.test", Port: 1389, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}, Authentication: b, Realm: "EXAMPLE.TEST", Protection: "gss_seal", EnableMutations: true}
		edit(&options)
		if owner, err := adclient.New(options); err == nil || owner != nil {
			t.Fatal("unsafe constructor accepted")
		}
	}
	owner, _ := brokerClient(t, b, peer, nil)
	result, _, err := owner.Mutate(t.Context(), facadeMutation(adclient.MutationDelete))
	if result.Outcome != adclient.MutationNotSent || !errors.Is(err, adclient.ErrMutationDisabled) {
		t.Fatal(result, err)
	}
	client, broker, wire := mutationFacade(t, "gss_seal", nil)
	var missingContext context.Context
	if missingResult, _, missingErr := client.Mutate(missingContext, facadeMutation(adclient.MutationDelete)); missingResult.Outcome != adclient.MutationNotSent || missingErr == nil || broker.acquired.Load() != 0 {
		t.Fatal("nil context admitted", missingResult, missingErr)
	}
	result, _, err = client.Mutate(t.Context(), adclient.MutationRequest{})
	if result.Outcome != adclient.MutationNotSent || !errors.Is(err, adclient.ErrInvalidMutation) || broker.acquired.Load() != 0 || wire.dials.Load() != 0 {
		t.Fatal("invalid input admitted", result, err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	result, _, err = client.Mutate(canceled, facadeMutation(adclient.MutationDelete))
	if result.Outcome != adclient.MutationNotSent || !errors.Is(err, context.Canceled) || broker.acquired.Load() != 0 {
		t.Fatal(result, err)
	}
	broker.mu.Lock()
	broker.locked = true
	broker.mu.Unlock()
	result, _, err = client.Mutate(t.Context(), facadeMutation(adclient.MutationDelete))
	if result.Outcome != adclient.MutationNotSent || !errors.Is(err, errBrokerLocked) || broker.acquired.Load() != 1 || broker.released.Load() != 0 || wire.dials.Load() != 0 {
		t.Fatal("denial sent mutation", result, err)
	}
}

func TestMutationFacadeAllOperationsReauthorizeWithProvenance(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			client, b, peer := mutationFacade(t, protection, nil)
			var connection adclient.ConnectionID
			for _, operation := range []adclient.MutationOperation{adclient.MutationAdd, adclient.MutationModify, adclient.MutationDelete} {
				result, receipt, err := client.Mutate(t.Context(), facadeMutation(operation))
				if err != nil || result.Outcome != adclient.MutationApplied || result.ResultCode != 0 {
					t.Fatal(result, err)
				}
				if receipt.Source != adclient.EndpointExplicit || receipt.Endpoint.Hostname != "dc.example.test" || receipt.DialAddress != peer.address || receipt.Peer != "pipe" || receipt.ConnectionID == 0 {
					t.Fatal("lost socket receipt", receipt)
				}
				if connection != 0 && connection != receipt.ConnectionID {
					t.Fatal("unexpected reconnect")
				}
				connection = receipt.ConnectionID
			}
			if b.acquired.Load() != 3 || b.released.Load() != 3 || b.contexts.Load() != 1 || peer.dials.Load() != 1 || peer.mutations.Load() != 3 || peer.searches.Load() != 0 {
				t.Fatal("hidden admission/dial/read/write")
			}
			if _, err := client.Search(t.Context(), brokerSearch()); err != nil {
				t.Fatal("read behavior changed", err)
			}
			b.rotate(false)
			result, receipt, err := client.Mutate(t.Context(), facadeMutation(adclient.MutationDelete))
			if err != nil || result.Outcome != adclient.MutationApplied || receipt.ConnectionID == connection || peer.dials.Load() != 2 || b.deleted.Load() != 1 || b.acquired.Load() != 5 || b.released.Load() != 5 {
				t.Fatal("generation did not rebind", result, receipt, err)
			}
		})
	}
}

func TestMutationFacadeTerminalOutcomesNeverReplay(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		for _, code := range []int64{-1, ldap.LDAPResultInsufficientAccessRights, ldap.LDAPResultReferral} {
			t.Run(fmt.Sprintf("%s/%d", protection, code), func(t *testing.T) {
				client, b, peer := mutationFacade(t, protection, nil)
				peer.mutationReply = func(id int64, request *ber.Packet) []byte {
					if code < 0 {
						return nil
					}
					return brokerMessage(id, request.Children[1].Tag+1, code, "")
				}
				result, receipt, err := client.Mutate(t.Context(), facadeMutation(adclient.MutationModify))
				want := adclient.MutationRejected
				if code < 0 {
					want = adclient.MutationUnknown
				}
				if err == nil || result.Outcome != want || receipt.ConnectionID == 0 {
					t.Fatal(result, receipt, err)
				}
				if code < 0 && !errors.Is(err, adclient.ErrMutationOutcomeUnknown) {
					t.Fatal("unknown cause lost", err)
				}
				if code >= 0 && int64(result.ResultCode) != code {
					t.Fatal("rejection code lost", result)
				}
				for i := 0; i < 3; i++ {
					next, nextReceipt, nextErr := client.Mutate(t.Context(), facadeMutation(adclient.MutationModify))
					if next.Outcome != adclient.MutationNotSent || !errors.Is(nextErr, adclient.ErrPinnedFailed) || nextReceipt.Endpoint.Hostname != receipt.Endpoint.Hostname {
						t.Fatal("terminal sequence restarted", next, nextReceipt, nextErr)
					}
				}
				if b.acquired.Load() != 1 || b.released.Load() != 1 || peer.dials.Load() != 1 || peer.mutations.Load() != 1 {
					t.Fatal("unknown/rejected outcome replayed")
				}
			})
		}
	}
}

func TestMutationFacadePreservesReplyOnFinalRevocation(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		for _, code := range []int64{0, ldap.LDAPResultInsufficientAccessRights} {
			t.Run(fmt.Sprintf("%s/%d", protection, code), func(t *testing.T) {
				var b *broker
				client, b, peer := mutationFacade(t, protection, func(options *adclient.Options) {
					options.Hooks.Trace = func(_ context.Context, event observe.TraceEvent) {
						if event.Operation == "ad_mutation" && event.Phase == observe.TraceCompleted {
							b.mu.Lock()
							b.cancel(errBrokerLocked)
							b.mu.Unlock()
						}
					}
				})
				peer.mutationReply = func(id int64, request *ber.Packet) []byte {
					return brokerMessage(id, request.Children[1].Tag+1, code, "")
				}
				result, receipt, err := client.Mutate(t.Context(), facadeMutation(adclient.MutationDelete))
				want := adclient.MutationApplied
				if code != 0 {
					want = adclient.MutationRejected
				}
				if result.Outcome != want || int64(result.ResultCode) != code || !errors.Is(err, adclient.ErrAuthenticationInvalidated) || !errors.Is(err, errBrokerLocked) || receipt.ConnectionID == 0 || b.released.Load() != 1 || b.deleted.Load() != 1 {
					t.Fatal("known reply lost on revoke", result, receipt, err)
				}
				b.rotate(false)
				if next, _, err := client.Mutate(t.Context(), facadeMutation(adclient.MutationDelete)); next.Outcome != adclient.MutationNotSent || !errors.Is(err, adclient.ErrPinnedFailed) || peer.dials.Load() != 1 || b.acquired.Load() != 1 {
					t.Fatal("late failure restarted lane", next, err)
				}
			})
		}
	}
}

func TestMutationFacadeRevocationDrainsDispatchedWrite(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			client, b, peer := mutationFacade(t, protection, nil)
			entered, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			var once sync.Once
			peer.beforeReply = func() { once.Do(func() { close(entered) }); <-release }
			done := make(chan error, 1)
			go func() {
				result, receipt, err := client.Mutate(t.Context(), facadeMutation(adclient.MutationAdd))
				if result.Outcome != adclient.MutationUnknown || receipt.ConnectionID == 0 {
					done <- errors.New("lost dispatched outcome")
					return
				}
				done <- err
			}()
			<-entered
			b.rotate(true)
			if err := <-done; !errors.Is(err, adclient.ErrMutationOutcomeUnknown) || !errors.Is(err, adclient.ErrAuthenticationInvalidated) || !errors.Is(err, errBrokerLocked) {
				t.Fatal(err)
			}
			b.rotate(false)
			if _, _, err := client.Mutate(t.Context(), facadeMutation(adclient.MutationAdd)); !errors.Is(err, adclient.ErrPinnedFailed) {
				t.Fatal("replayed after recovery", err)
			}
			if peer.mutations.Load() != 1 || peer.dials.Load() != 1 || b.acquired.Load() != 1 || b.released.Load() != 1 || b.deleted.Load() != 1 {
				t.Fatal("revocation not drained")
			}
		})
	}
}

func TestMutationFacadeSnapshotBeforeResolution(t *testing.T) {
	request := facadeMutation(adclient.MutationModify)
	original := bytes.Clone(request.Changes[0].Attribute.Values[0])
	resolver := &pinnedResolver{lookup: func(ctx context.Context, _ string) ([]string, error) {
		clear(request.Changes[0].Attribute.Values[0])
		return []string{"192.0.2.10"}, ctx.Err()
	}}
	client, _, peer := mutationFacade(t, "gss_seal", func(options *adclient.Options) {
		options.Endpoint.Addresses = nil
		options.Resolver = resolver
	})
	peer.mutationReply = func(id int64, packet *ber.Packet) []byte {
		actual := packet.Children[1].Children[1].Children[0].Children[1].Children[1].Children[0].Data.Bytes()
		if !bytes.Equal(actual, original) {
			t.Error("request changed during resolution")
		}
		return brokerMessage(id, ldap.ApplicationModifyResponse, 0, "")
	}
	if result, _, err := client.Mutate(t.Context(), request); err != nil || result.Outcome != adclient.MutationApplied || resolver.calls.Load() != 1 {
		t.Fatal(result, err)
	}
}
