package krb5

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/dns"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/types"
)

const contextKDCURL = "https://operation.invalid/KdcProxy"

func restrictContextKDCs(config *krbconfig.Config) {
	config.LibDefaults.DNSLookupKDC = false
	for index := range config.Realms {
		config.Realms[index].KDC = []string{contextKDCURL}
	}
}

func NewContextService(ctx context.Context, cfg Config, kdcOverride string) *Service {
	ctx, cancel := context.WithTimeout(ctx, kdcRequestTimeout)
	service := &Service{
		cache: NewMemoryClientCache(), config: NewConfigBuilder(), ticketCache: NewTicketCache(),
		cacheKeys:    make(map[string]string),
		operationCtx: ctx, operationCancel: cancel, kdcOverride: kdcOverride,
	}
	service.Prepare(cfg)
	return service
}

func (s *Service) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.Shutdown(ctx)
}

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
	return s.cache.Close(ctx)
}

type contextKDCTransport struct {
	ctx       context.Context
	override  string
	homeRealm string
}

type leasedKDCTransport struct {
	mu        sync.RWMutex
	ctx       context.Context
	override  string
	homeRealm string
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

func (transport *leasedKDCTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	transport.mu.RLock()
	ctx := transport.ctx
	transport.mu.RUnlock()
	if ctx == nil {
		request.Body.Close()
		return nil, fmt.Errorf("Kerberos client operation requires a lease")
	}
	return (contextKDCTransport{ctx: ctx, override: transport.override, homeRealm: transport.homeRealm}).RoundTrip(request)
}

func (transport contextKDCTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	defer request.Body.Close()
	if err := transport.ctx.Err(); err != nil {
		return nil, err
	}
	encoded, err := io.ReadAll(io.LimitReader(request.Body, maxKRBFrame+4097))
	if err != nil {
		return nil, err
	}
	if len(encoded) > maxKRBFrame+4096 {
		return nil, fmt.Errorf("oversized KDC proxy message")
	}
	var message types.KDCProxyMessage
	if err := message.Unmarshal(encoded); err != nil {
		return nil, err
	}
	payload, err := message.KerberosMessage()
	if err != nil {
		return nil, err
	}
	realm, requestType, err := extractRealmFromKRBRequest(payload)
	if err != nil {
		return nil, err
	}
	override := transport.override
	if transport.homeRealm != "" && !strings.EqualFold(realm, transport.homeRealm) {
		override = ""
	}
	candidates, err := kdcCandidatesContext(transport.ctx, realm, override)
	if err != nil {
		return nil, err
	}
	response, _, _, err := raceForwardContext(transport.ctx, payload, candidates, realm, requestType, "auto")
	if err != nil {
		return nil, err
	}
	reply, err := types.NewKDCProxyMessage(response, realm, 0)
	if err != nil {
		return nil, err
	}
	body, err := reply.Marshal()
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/kerberos"}}, Body: io.NopCloser(bytes.NewReader(body)), Request: request}, nil
}

func kdcCandidatesContext(ctx context.Context, realm, override string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if override != "" {
		return []string{normalizeKDCAddress(override)}, nil
	}
	domain := strings.ToLower(strings.TrimSuffix(realm, "."))
	controllers := krbServersForDomain(domain)
	candidates := make([]string, 0, len(controllers))
	for _, controller := range controllers {
		candidates = append(candidates, normalizeKDCAddress(controller))
	}
	if len(candidates) > 0 {
		return candidates, nil
	}
	if !dns.IsResolverInitialized() {
		return nil, fmt.Errorf("no KDC available for %s", realm)
	}
	_, records, err := dns.GetResolver().LookupSRV(ctx, "_kerberos._tcp."+domain+".")
	if err != nil {
		return nil, err
	}
	for _, record := range records {
		candidates = append(candidates, net.JoinHostPort(strings.TrimSuffix(record.Target, "."), strconv.Itoa(int(record.Port))))
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no KDC available for %s", realm)
	}
	return candidates, nil
}
