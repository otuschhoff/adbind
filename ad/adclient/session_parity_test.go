package adclient_test

import (
	"context"
	"crypto/x509"
	"errors"
	"sync/atomic"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/adclient"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/ldap/v3"
)

const (
	sessionTLS      = "tls"
	sessionGSS      = "gss_seal"
	sessionDC       = "dc1.example.test"
	namingContext   = "defaultNamingContext"
	wrongServerName = "wrong certificate name"
	readCapacity    = "read capacity"
)

func TestLDAPSessionAssemblyParity(t *testing.T) {
	t.Parallel()
	for _, lane := range []struct {
		name string
		race bool
	}{{name: "serial", race: false}, {name: "race", race: true}} {
		t.Run(lane.name, func(t *testing.T) {
			t.Parallel()
			for _, test := range []struct {
				name, protection string
				checkErr         func(error) bool
			}{
				{name: "starttls", protection: sessionTLS, checkErr: nil},
				{name: "sealed", protection: sessionGSS, checkErr: nil},
				{name: wrongServerName, protection: sessionTLS, checkErr: func(err error) bool {
					_, ok := errors.AsType[x509.HostnameError](err)
					return ok
				}},
				{name: readCapacity, protection: sessionGSS, checkErr: func(err error) bool {
					return errors.Is(err, adldap.ErrCapacity)
				}},
			} {
				t.Run(test.name, func(t *testing.T) {
					t.Parallel()
					assertLDAPAssemblyParity(t, lane.race, test.name, test.protection, test.checkErr)
				})
			}
		})
	}
}

func assertLDAPAssemblyParity(
	t *testing.T, race bool, name, protection string, checkErr func(error) bool,
) {
	t.Helper()
	var connects, searches atomic.Int32
	hooks := observe.Hooks{Trace: countLDAPStarts(&connects, &searches), Logger: nil, Observe: nil, Exchange: nil}
	fixture := newRaceFixtureWithHooks(t, protection, "", hooks)
	// Use a single discovered endpoint so result and count assertions apply
	// identically to the serial path and the racing candidate.
	fixture.resolver.targets = fixture.resolver.targets[:1]
	peer := fixture.peers[0]
	wantWireSearches := int32(1)
	profile := adclient.DefaultReadProfile()
	switch name {
	case wrongServerName:
		peer.tls = fixture.peers[1].tls // Trusted, but for the other discovered name.
		peer.tcp = true
		wantWireSearches = 0
	case readCapacity:
		profile.MaxValues = 1
		peer.entryReply = func(id int64, _ *ber.Packet) []byte {
			return pinnedEntry(id, "", map[string][][]byte{namingContext: {{'a'}, {'b'}}})
		}
	}
	search := paritySearch(t, fixture.owner, profile, race)
	rows, provenance, err := search(t.Context(), brokerSearch(), adclient.SearchOptions{SingleNamingContext: false})
	if checkErr == nil {
		assertLDAPAssemblyResult(t, rows, provenance, err, peer.address)
	} else if rows != nil || !checkErr(err) {
		t.Fatalf("expected no rows and matching typed failure, got %v, %v", rows, err)
	}
	assertLDAPAssemblyCounts(t, fixture, wantWireSearches)
	if connects.Load() != 1 || searches.Load() != 1 {
		t.Fatalf("missing or duplicate LDAP hooks: connects=%d searches=%d", connects.Load(), searches.Load())
	}
}

func assertLDAPAssemblyCounts(t *testing.T, fixture *raceFixture, wantWireSearches int32) {
	t.Helper()
	peer := fixture.peers[0]
	if peer.dials.Load() != 1 || peer.searches.Load() != wantWireSearches || fixture.peers[1].dials.Load() != 0 {
		t.Fatalf("unexpected wire work: dials=%d/%d searches=%d", peer.dials.Load(),
			fixture.peers[1].dials.Load(), peer.searches.Load())
	}
	if fixture.broker.acquired.Load() != 1 || fixture.broker.released.Load() != 1 ||
		fixture.broker.contexts.Load() != wantWireSearches {
		t.Fatalf("unexpected broker work: acquired=%d released=%d contexts=%d",
			fixture.broker.acquired.Load(), fixture.broker.released.Load(), fixture.broker.contexts.Load())
	}
}

func countLDAPStarts(connects, searches *atomic.Int32) func(context.Context, observe.TraceEvent) {
	return func(_ context.Context, event observe.TraceEvent) {
		if event.Phase != observe.TraceStarted {
			return
		}
		switch event.Operation {
		case "ldap_connect":
			connects.Add(1)
		case "ldap_search":
			searches.Add(1)
		}
	}
}

type paritySearchFunc func(context.Context, *ldap.SearchRequest, adclient.SearchOptions) (
	[]adclient.Entry, adclient.EndpointProvenance, error,
)

func paritySearch(t *testing.T, owner *adclient.Client, profile adclient.ReadProfile, race bool) paritySearchFunc {
	t.Helper()
	lane, err := owner.WithReadProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := lane.Close(context.Background()); closeErr != nil {
			t.Error(closeErr)
		}
	})
	if !race {
		return lane.SearchWithProvenance
	}
	racer, err := lane.WithRacing(adclient.RaceOptions{
		Mode: adclient.RaceSingleUse, MaxCandidates: 1, MaxConcurrentOperations: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := racer.Close(context.Background()); closeErr != nil {
			t.Error(closeErr)
		}
	})
	return racer.SearchWithProvenance
}

func assertLDAPAssemblyResult(
	t *testing.T, rows []adclient.Entry, provenance adclient.EndpointProvenance, err error, address string,
) {
	t.Helper()
	if err != nil || len(rows) != 1 {
		t.Fatalf("expected one protected search result: %v, %v", rows, err)
	}
	if provenance.Source != adclient.EndpointDiscovered || provenance.Endpoint.Hostname != sessionDC ||
		provenance.DialAddress != address || provenance.Peer == "" || provenance.ConnectionID == 0 {
		t.Fatalf("unexpected endpoint/socket provenance: %+v", provenance)
	}
}
