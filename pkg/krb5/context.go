package krb5

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	kdc "github.com/otuschhoff/adbind/internal/kdcforward"
	"github.com/otuschhoff/adbind/pkg/logging"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
)

const contextKDCURL = "https://operation.invalid/KdcProxy"

func restrictContextKDCs(config *krbconfig.Config) {
	config.LibDefaults.DNSLookupKDC = false
	for index := range config.Realms {
		config.Realms[index].KDC = []string{contextKDCURL}
	}
}

// NewContextService creates a bounded operation-owned Kerberos service.
func NewContextService(ctx context.Context, appLogger *logging.Logger, cfg Config, kdcOverride string) *Service {
	return (&Owner{logger: appLogger}).NewContextService(ctx, cfg, kdcOverride)
}

// NewContextService creates a bounded operation-owned service using this owner's topology.
func (o *Owner) NewContextService(ctx context.Context, cfg Config, kdcOverride string) *Service {
	ctx, cancel := context.WithTimeout(ctx, kdcRequestTimeout)
	return o.newOwnedService(ctx, cancel, cfg, kdcOverride)
}

func (o *Owner) newOwnedService(ctx context.Context, cancel context.CancelFunc, cfg Config, kdcOverride string) *Service {
	topology := o.topology
	if cfg.Resolver != nil {
		topology.resolver = cfg.Resolver
	}
	service := newService(o.logger, topology, o.stores)
	service.operationCtx, service.operationCancel, service.kdcOverride = ctx, cancel, kdcOverride
	service.Prepare(cfg)
	return service
}

// Close shuts down an owned service and waits for its cache to drain.
func (s *Service) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.Shutdown(ctx)
}

// Shutdown releases owned clients and closes the service cache within ctx.
func (s *Service) Shutdown(ctx context.Context) error {
	s.ownedClose.Do(func() {
		if s.operationCancel != nil {
			s.operationCancel()
		}
		s.mu.Lock()
		s.closed = true
		leases := s.leases
		s.leases = nil
		owned := s.ownedClients
		s.ownedClients = nil
		s.activeClient = nil
		s.mu.Unlock()
		for _, lease := range leases {
			lease.Release()
		}
		for _, value := range owned {
			value.Destroy()
		}
	})
	if err := s.cache.Close(ctx); err != nil {
		return fmt.Errorf("drain Kerberos client cache: %w", err)
	}
	return nil
}

type contextKDCTransport struct {
	ctx       context.Context
	override  string
	homeRealm string
	topology  topology
}

type leasedKDCTransport struct {
	mu        sync.RWMutex
	ctx       context.Context
	override  string
	homeRealm string
	topology  topology
}

func (transport *leasedKDCTransport) setContext(ctx context.Context) {
	transport.mu.Lock()
	transport.ctx = ctx
	transport.mu.Unlock()
}

func (transport *leasedKDCTransport) clearContext() {
	transport.mu.Lock()
	transport.ctx = nil
	transport.mu.Unlock()
}

// SetContext assigns the lease context used by Kerberos HTTP requests.
func (transport *leasedKDCTransport) SetContext(ctx context.Context) { transport.setContext(ctx) }

// ClearContext detaches the operation context from the transport lease.
func (transport *leasedKDCTransport) ClearContext() { transport.clearContext() }

// RoundTrip forwards a Kerberos request while the transport lease is active.
func (transport *leasedKDCTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	transport.mu.RLock()
	ctx := transport.ctx
	transport.mu.RUnlock()
	if ctx == nil {
		closeErr := request.Body.Close()
		return nil, errors.Join(errors.New("kerberos client operation requires a lease"), closeErr)
	}
	return (contextKDCTransport{ctx: ctx, override: transport.override, homeRealm: transport.homeRealm, topology: transport.topology}).RoundTrip(request)
}

// RoundTrip forwards a Kerberos request through the operation KDC context.
func (transport contextKDCTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := kdc.ProxyRoundTrip(transport.ctx, request, func(ctx context.Context, realm string) ([]string, error) {
		override := transport.override
		if transport.homeRealm != "" && !strings.EqualFold(realm, transport.homeRealm) {
			override = ""
		}
		return transport.topology.kdcCandidates(ctx, realm, override)
	}, transport.topology.transportOptions())
	if err != nil {
		return response, fmt.Errorf("forward Kerberos proxy request: %w", err)
	}
	return response, nil
}

func (t topology) kdcCandidates(ctx context.Context, realm, override string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("discover Kerberos KDC candidates: %w", err)
	}
	if override != "" {
		return []string{normalizeKDCAddress(override)}, nil
	}
	domain := strings.ToLower(strings.TrimSuffix(realm, "."))
	controllers := t.servers(domain)
	candidates := make([]string, 0, len(controllers))
	for _, controller := range controllers {
		candidates = append(candidates, normalizeKDCAddress(controller))
	}
	if len(candidates) > 0 {
		return candidates, nil
	}
	if t.resolver == nil {
		return nil, fmt.Errorf("no KDC available for %s", realm)
	}
	_, records, err := t.resolver.LookupSRV(ctx, "_kerberos._tcp."+domain+".")
	if err != nil {
		return nil, fmt.Errorf("look up Kerberos KDCs in DNS: %w", err)
	}
	for _, record := range records {
		candidates = append(candidates, net.JoinHostPort(strings.TrimSuffix(record.Target, "."), strconv.Itoa(int(record.Port))))
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no KDC available for %s", realm)
	}
	return candidates, nil
}
