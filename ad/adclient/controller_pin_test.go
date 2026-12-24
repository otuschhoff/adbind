package adclient_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/otuschhoff/adbind/ad/adclient"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

type fakePinClient struct {
	query  func(context.Context, adclient.SearchRequest, adclient.SearchOptions) ([]adclient.Entry, adclient.EndpointProvenance, error)
	mutate func(context.Context, adclient.MutationRequest) (adclient.MutationResult, adclient.EndpointProvenance, error)
	closed bool
}

func (f *fakePinClient) QueryWithProvenance(ctx context.Context, req adclient.SearchRequest, opts adclient.SearchOptions) ([]adclient.Entry, adclient.EndpointProvenance, error) {
	return f.query(ctx, req, opts)
}

func (f *fakePinClient) Mutate(ctx context.Context, req adclient.MutationRequest) (adclient.MutationResult, adclient.EndpointProvenance, error) {
	return f.mutate(ctx, req)
}

func (*fakePinClient) ReadProfile() adclient.ReadProfile { return adclient.ReadProfile{MaxValues: 50} }

func (f *fakePinClient) Close(context.Context) error {
	f.closed = true
	return nil
}

func testPinProvenance(connID adclient.ConnectionID) adclient.EndpointProvenance {
	return adclient.EndpointProvenance{
		Source:       adclient.EndpointExplicit,
		Endpoint:     adclient.Endpoint{Hostname: "dc1.example.test", Port: 389},
		ConnectionID: connID,
	}
}

func TestControllerPinProvenanceAndUnreachable(t *testing.T) {
	t.Parallel()
	const host = "dc1.example.test"
	const addr = host + ":389"

	t.Run("first query error with zero connection is unreachable", func(t *testing.T) {
		t.Parallel()
		pin := adclient.NewControllerPin(&fakePinClient{
			query: func(context.Context, adclient.SearchRequest, adclient.SearchOptions) ([]adclient.Entry, adclient.EndpointProvenance, error) {
				return nil, adclient.EndpointProvenance{}, errors.New("dial tcp refused")
			},
		}, addr)
		_, err := pin.Query(t.Context(), adldap.SearchRequest{BaseDN: "DC=example,DC=test", Filter: "(objectClass=*)"})
		if !errors.Is(err, adclient.ErrPinUnreachable) {
			t.Fatalf("err = %v, want ErrPinUnreachable", err)
		}
	})

	t.Run("connection change mid-session fails with ErrPinProvenance", func(t *testing.T) {
		t.Parallel()
		var calls adclient.ConnectionID
		pin := adclient.NewControllerPin(&fakePinClient{
			query: func(_ context.Context, _ adclient.SearchRequest, opts adclient.SearchOptions) ([]adclient.Entry, adclient.EndpointProvenance, error) {
				calls++
				if !opts.SingleNamingContext {
					t.Error("expected SingleNamingContext=true for non-empty BaseDN")
				}
				return []adclient.Entry{{DN: "DC=example,DC=test"}}, testPinProvenance(calls), nil
			},
		}, addr)
		if _, err := pin.Query(t.Context(), adldap.SearchRequest{BaseDN: "DC=example,DC=test", Filter: "(objectClass=*)"}); err != nil {
			t.Fatalf("first query: %v", err)
		}
		if pin.ConnectionID() != 1 {
			t.Fatalf("ConnectionID = %d, want 1", pin.ConnectionID())
		}
		if _, err := pin.Query(t.Context(), adldap.SearchRequest{BaseDN: "DC=example,DC=test", Filter: "(objectClass=*)"}); !errors.Is(err, adclient.ErrPinProvenance) {
			t.Fatalf("second query err = %v, want ErrPinProvenance", err)
		}
	})

	t.Run("mutate verifies locked connection", func(t *testing.T) {
		t.Parallel()
		var mutateConn adclient.ConnectionID = 1
		pin := adclient.NewControllerPin(&fakePinClient{
			query: func(context.Context, adclient.SearchRequest, adclient.SearchOptions) ([]adclient.Entry, adclient.EndpointProvenance, error) {
				return []adclient.Entry{{DN: "DC=example,DC=test"}}, testPinProvenance(1), nil
			},
			mutate: func(context.Context, adclient.MutationRequest) (adclient.MutationResult, adclient.EndpointProvenance, error) {
				return adclient.MutationResult{Outcome: adclient.MutationApplied}, testPinProvenance(mutateConn), nil
			},
		}, addr)
		if _, err := pin.Query(t.Context(), adldap.SearchRequest{BaseDN: "DC=example,DC=test", Filter: "(objectClass=*)"}); err != nil {
			t.Fatal(err)
		}
		res, err := pin.Mutate(t.Context(), adclient.MutationRequest{})
		if err != nil || res.Outcome != adclient.MutationApplied {
			t.Fatalf("matching mutate = (%+v, %v)", res, err)
		}
		mutateConn = 2
		res, err = pin.Mutate(t.Context(), adclient.MutationRequest{})
		if !errors.Is(err, adclient.ErrPinProvenance) || res.Outcome != adclient.MutationUnknown {
			t.Fatalf("mismatched mutate = (%+v, %v), want MutationUnknown + ErrPinProvenance", res, err)
		}
	})
}

func TestControllerPinVerifyController(t *testing.T) {
	t.Parallel()
	const (
		host       = "dc1.example.test"
		addr       = host + ":389"
		domainBase = "DC=example,DC=test"
		ntdsDN     = "CN=NTDS Settings,CN=DC1,CN=Servers,CN=Default,CN=Sites,CN=Configuration," + domainBase
	)
	domSID, _ := secdesc.ParseSID("S-1-5-21-1-2-3")
	domSIDWire, _ := secdesc.EncodeSID(domSID)

	makePin := func(rodc bool) *adclient.ControllerPin {
		rodcVal := "FALSE"
		if rodc {
			rodcVal = "TRUE"
		}
		return adclient.NewControllerPin(&fakePinClient{
			query: func(_ context.Context, req adclient.SearchRequest, _ adclient.SearchOptions) ([]adclient.Entry, adclient.EndpointProvenance, error) {
				prov := testPinProvenance(7)
				switch {
				case req.BaseDN == "":
					return []adclient.Entry{{Attributes: []adldap.Attribute{
						{Name: "defaultNamingContext", Values: [][]byte{[]byte(domainBase)}},
						{Name: "configurationNamingContext", Values: [][]byte{[]byte("CN=Configuration," + domainBase)}},
						{Name: "schemaNamingContext", Values: [][]byte{[]byte("CN=Schema,CN=Configuration," + domainBase)}},
						{Name: "dnsHostName", Values: [][]byte{[]byte(host)}},
						{Name: "dsServiceName", Values: [][]byte{[]byte(ntdsDN)}},
					}}}, prov, nil
				case adldap.EqualDN(req.BaseDN, ntdsDN):
					return []adclient.Entry{{DN: ntdsDN, Attributes: []adldap.Attribute{
						{Name: "msDS-isRODC", Values: [][]byte{[]byte(rodcVal)}},
					}}}, prov, nil
				case adldap.EqualDN(req.BaseDN, domainBase):
					return []adclient.Entry{{DN: domainBase, Attributes: []adldap.Attribute{
						{Name: schema.AttrObjectSID, Values: [][]byte{domSIDWire}},
					}}}, prov, nil
				default:
					t.Fatalf("unexpected query: %#v", req)
					return nil, prov, nil
				}
			},
		}, addr)
	}

	sid, err := makePin(false).VerifyController(t.Context(), domainBase, host, false)
	if err != nil || sid != domSID.String() {
		t.Fatalf("VerifyController(writable) = (%q, %v)", sid, err)
	}
	if _, err := makePin(true).VerifyController(t.Context(), domainBase, host, false); !errors.Is(err, adclient.ErrPinRoleMismatch) {
		t.Fatalf("VerifyController(rodc vs writable) err = %v, want ErrPinRoleMismatch", err)
	}
}

func TestControllerPinConcurrentQueriesAndNilGuards(t *testing.T) {
	t.Parallel()

	const addr = "dc1.example.test:389"
	pin := adclient.NewControllerPin(&fakePinClient{
		query: func(context.Context, adclient.SearchRequest, adclient.SearchOptions) ([]adclient.Entry, adclient.EndpointProvenance, error) {
			return []adclient.Entry{{DN: "DC=example,DC=test"}}, testPinProvenance(42), nil
		},
	}, addr)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := pin.Query(t.Context(), adldap.SearchRequest{BaseDN: "DC=example,DC=test", Filter: "(objectClass=*)"}); err != nil {
				t.Errorf("concurrent Query: %v", err)
			}
			_ = pin.ConnectionID()
			_ = pin.SameConnection(testPinProvenance(42))
		})
	}
	wg.Wait()
	if pin.ConnectionID() != 42 {
		t.Fatalf("ConnectionID = %d, want 42", pin.ConnectionID())
	}

	var nilPin *adclient.ControllerPin
	if err := nilPin.Close(t.Context()); err != nil {
		t.Fatalf("nilPin.Close = %v", err)
	}
	if _, err := nilPin.Query(t.Context(), adldap.SearchRequest{}); !errors.Is(err, adclient.ErrClosed) {
		t.Fatalf("nilPin.Query err = %v, want ErrClosed", err)
	}
	var nilClient *adclient.Client
	if err := nilClient.Close(t.Context()); err != nil {
		t.Fatalf("nilClient.Close = %v", err)
	}
	if _, err := nilClient.Query(t.Context(), adldap.SearchRequest{}); !errors.Is(err, adclient.ErrClosed) {
		t.Fatalf("nilClient.Query err = %v, want ErrClosed", err)
	}
	var nilRacer *adclient.RaceClient
	if err := nilRacer.Close(t.Context()); err != nil {
		t.Fatalf("nilRacer.Close = %v", err)
	}
	var nilView *adclient.SearchView
	if _, err := nilView.Query(t.Context(), adldap.SearchRequest{}); !errors.Is(err, adclient.ErrClosed) {
		t.Fatalf("nilView.Query err = %v, want ErrClosed", err)
	}
}
