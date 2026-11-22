package identityquery

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"
)

type controllerFixture struct {
	Backend
	info ControllerInfo
	err  error
}

func (b controllerFixture) GetQueryController() (ControllerInfo, error) { return b.info, b.err }

func TestControllerRequiresCompleteOwnedFactsAndAvailableProvider(t *testing.T) {
	service := serviceFor(t, fixtureBackend())
	if _, err := service.Controller(t.Context(), "A"); CodeOf(err) != Unsupported {
		t.Fatal("missing discovery provider became success", err)
	}
	info := ControllerInfo{
		Hostname: "dc.a.test", Domain: "a.test", Forest: "a.test",
		DomainGUID: "12345678-1234-5678-9abc-123456789abc", Address: netip.MustParseAddr("192.0.2.10"), ServerSite: "Site",
	}
	providerErr := error(nil)
	open := service.scopes[0].Open
	service.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
		backend, fence := open(ctx)
		return controllerFixture{Backend: backend, info: info, err: providerErr}, fence
	}
	if got, err := service.Controller(t.Context(), "A"); err != nil || got != info {
		t.Fatal("explicit controller metadata lost", got, err)
	}
	original := info
	for _, mutate := range []func(*ControllerInfo){
		func(i *ControllerInfo) { i.Domain = "foreign.test" },
		func(i *ControllerInfo) { i.Hostname = "bad/name" },
		func(i *ControllerInfo) { i.Forest = "" },
		func(i *ControllerInfo) { i.Address = netip.Addr{} },
		func(i *ControllerInfo) { i.Address = netip.IPv4Unspecified() },
		func(i *ControllerInfo) { i.Address = netip.MustParseAddr("224.0.0.1") },
		func(i *ControllerInfo) { i.DomainGUID = "00000000-0000-0000-0000-000000000000" },
		func(i *ControllerInfo) { i.DomainGUID = "invalid-guid" },
		func(i *ControllerInfo) { i.ServerSite = "site\x00extra" },
	} {
		info = original
		mutate(&info)
		if got, err := service.Controller(t.Context(), "A"); CodeOf(err) != InvalidMapping || got != (ControllerInfo{}) {
			t.Fatal("invalid controller metadata published", got, err)
		}
	}
	info = original
	cause := &os.PathError{Op: "read", Path: "fixture", Err: errors.New("synthetic provider unavailable")}
	providerErr = cause
	if got, err := service.Controller(t.Context(), "A"); got != (ControllerInfo{}) || CodeOf(err) != Unavailable {
		t.Fatal("provider failure became discovery success", got, err)
	} else if underlying, ok := errors.AsType[*os.PathError](err); !ok || underlying != cause {
		t.Fatal("controller failure lost typed provider cause", err)
	}
}
