package adclient_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/ldap/v3"
)

func principalScopeControls(t *testing.T, request *ber.Packet, root bool) int {
	t.Helper()
	if len(request.Children) != 3 {
		return 0
	}
	scoped := 0
	for _, encoded := range request.Children[2].Children {
		control, err := ldap.DecodeControl(encoded)
		if err != nil {
			t.Error(err)
			continue
		}
		controlType := control.GetControlType()
		if controlType == "1.2.840.113556.1.4.1339" {
			scoped++
			value, ok := control.(*ldap.ControlString)
			if !ok || !value.Criticality || value.ControlValue != "" {
				t.Error("naming-context control changed")
			}
		}
		if root && controlType == ldap.ControlTypePaging {
			t.Error("RootDSE requested paging")
		}
	}
	return scoped
}

func principalReply(t *testing.T, id int64, request *ber.Packet, base, filter string, count int, singleNamingContext bool) []byte {
	t.Helper()
	query := request.Children[1]
	actualFilter, err := ldap.DecompileFilter(query.Children[6])
	if err != nil {
		t.Error(err)
	}
	root := query.Children[0].Data.Len() == 0
	scoped := principalScopeControls(t, request, root)
	if root {
		if scoped != 0 || actualFilter != "(objectClass=*)" || query.Children[1].Value != int64(ldap.ScopeBaseObject) {
			t.Error("RootDSE scope/filter changed", scoped, actualFilter)
		}
		return append(brokerAttributeEntry(id, "", "defaultNamingContext", base), brokerMessage(id, 5, 0, "")...)
	}
	var attributes []string
	for _, attribute := range query.Children[7].Children {
		attributes = append(attributes, attribute.Data.String())
	}
	expectedScope := 0
	if singleNamingContext {
		expectedScope = 1
	}
	if scoped != expectedScope || query.Children[0].Data.String() != base || actualFilter != filter ||
		query.Children[1].Value != int64(ldap.ScopeWholeSubtree) || query.Children[3].Value != int64(2) ||
		!reflect.DeepEqual(attributes, []string{"mail", "proxyAddresses"}) {
		t.Error("principal lookup escaped its lane/policy/projection", scoped, query.Children[0].Data.String(), actualFilter, attributes)
	}
	done, err := ber.ReadPacket(bytes.NewReader(brokerMessage(id, 5, 0, "")))
	if err != nil {
		t.Error(err)
		return nil
	}
	controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
	controls.AppendChild(ldap.NewControlPaging(0).Encode())
	done.AppendChild(controls)
	var response []byte
	for i := range count {
		response = append(response, brokerEntry(id, fmt.Sprintf("CN=user%d,%s", i, base))...)
	}
	return append(response, done.Bytes()...)
}

func TestPrincipalSelectorOrdinarySearchPolicyView(t *testing.T) {
	t.Parallel()
	for _, identity := range []struct{ principal, filter string }{
		{"alice@Example.TEST", "(&(objectClass=user)(|(userPrincipalName=alice@Example.TEST)(sAMAccountName=alice)))"},
		{"smtp/relay@Example.TEST", "(&(objectClass=user)(|(userPrincipalName=smtp/relay@Example.TEST)(servicePrincipalName=smtp/relay)))"},
	} {
		for _, scoped := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/scoped=%t", identity.principal, scoped), func(t *testing.T) {
				fixture := newRaceFixture(t, "gss_seal", "")
				for _, peer := range fixture.peers {
					peer.searchReply = func(id int64, request *ber.Packet) []byte {
						return principalReply(t, id, request, "DC=ordinary,DC=test", identity.filter, 1, scoped)
					}
				}
				selector, err := directory.UserByPrincipal(identity.principal, "EXAMPLE.TEST")
				if err != nil {
					t.Fatal(err)
				}
				var entry *adclient.Entry
				if scoped {
					entry, err = fixture.owner.WithSearchOptions(adclient.SearchOptions{SingleNamingContext: true}).FindUnique(t.Context(), selector, []string{"mail", "proxyAddresses"})
				} else {
					entry, err = fixture.owner.FindUnique(t.Context(), selector, []string{"mail", "proxyAddresses"})
				}
				if err != nil {
					t.Fatal(err)
				}
				if address, err := directory.CanonicalMail(entry); err != nil || address != "alice@example.test" ||
					fixture.peers[0].searches.Load()+fixture.peers[1].searches.Load() != 2 {
					t.Fatal(address, err)
				}
			})
		}
	}
}

func TestPrincipalSelectorCompleteRacedLaneSequence(t *testing.T) {
	t.Parallel()
	for _, identity := range []struct{ principal, filter string }{
		{"alice@Example.TEST", "(&(objectClass=user)(|(userPrincipalName=alice@Example.TEST)(sAMAccountName=alice)))"},
		{"smtp/relay@Example.TEST", "(&(objectClass=user)(|(userPrincipalName=smtp/relay@Example.TEST)(servicePrincipalName=smtp/relay)))"},
	} {
		for _, outcome := range []struct {
			name  string
			count int
			err   error
		}{{"unique", 1, nil}, {"empty", 0, directory.ErrNotFound}, {"ambiguous", 2, directory.ErrAmbiguous}} {
			t.Run(identity.principal+"/"+outcome.name, func(t *testing.T) {
				fixture := newRaceFixture(t, "gss_seal", "")
				entered := make(chan int, 2)
				permits := []chan struct{}{make(chan struct{}), make(chan struct{})}
				for i, peer := range fixture.peers {
					base := fmt.Sprintf("DC=lane%d,DC=test", i)
					peer.searchReply = func(id int64, request *ber.Packet) []byte {
						count := 1
						if i == 0 {
							count = outcome.count
						}
						response := principalReply(t, id, request, base, identity.filter, count, true)
						if request.Children[1].Children[0].Data.Len() != 0 {
							entered <- i
							select {
							case <-permits[i]:
							case <-peer.stop:
							}
						}
						return response
					}
				}
				racer, raceErr := fixture.owner.WithRacing(adclient.RaceOptions{Mode: adclient.RacePooled, MaxCandidates: 2})
				if raceErr != nil {
					t.Fatal(raceErr)
				}
				selector, selectorErr := directory.UserByPrincipal(identity.principal, "EXAMPLE.TEST")
				if selectorErr != nil {
					t.Fatal(selectorErr)
				}
				done := make(chan error, 1)
				go func() {
					entry, receipt, err := racer.WithSearchOptions(adclient.SearchOptions{SingleNamingContext: true}).FindUniqueWithProvenance(t.Context(), selector, []string{"mail", "proxyAddresses"})
					if receipt.Endpoint.Hostname != "dc1.example.test" {
						t.Error("wrong elected lane", receipt)
					}
					if outcome.err == nil && err == nil {
						address, mailErr := directory.CanonicalMail(entry)
						if mailErr != nil || address != "alice@example.test" {
							err = errors.Join(mailErr, fmt.Errorf("canonical address: %q", address))
						}
					} else if entry != nil {
						t.Error("negative result exposed an entry")
					}
					done <- err
				}()
				awaitRace(t, entered, 2)
				close(permits[0])
				select {
				case err := <-done:
					if outcome.err == nil && err != nil || outcome.err != nil && !errors.Is(err, outcome.err) {
						t.Fatal("first complete outcome replaced", err, outcome.err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("winner waited for losing reply")
				}
				close(permits[1])
				for _, peer := range fixture.peers {
					if peer.searches.Load() != 2 || peer.dials.Load() != 1 {
						t.Fatal("root/user lookup rerouted, retried or skipped", peer.searches.Load(), peer.dials.Load())
					}
				}
				if fixture.broker.contexts.Load() != 2 || fixture.broker.deleted.Load() != 1 ||
					fixture.broker.acquired.Load() != 1 || fixture.broker.released.Load() != 1 {
					t.Fatal("loser context or race grant did not drain")
				}
				cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				closeErr := racer.Close(cleanup)
				cancel()
				if closeErr != nil || fixture.broker.deleted.Load() != 2 || fixture.locator.Inventory().Closed || fixture.broker.validity.Err() != nil {
					t.Fatal("racer close leaked sessions or destroyed borrowed owners", closeErr)
				}
			})
		}
	}
}
