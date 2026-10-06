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

	"github.com/otuschhoff/adbind/pkg/dns"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v8/messages"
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
		cacheKeys: make(map[string]string), templates: make(map[string]clientTemplate), realmTpl: make(map[string]clientTemplate),
		operationCtx: ctx, operationCancel: cancel, kdcOverride: kdcOverride,
	}
	service.Prepare(cfg)
	return service
}

func (s *Service) Close() {
	if s.operationCtx == nil {
		return
	}
	s.ownedClose.Do(func() {
		s.operationCancel()
		s.mu.Lock()
		clients := s.ownedClients
		s.ownedClients = nil
		s.mu.Unlock()
		for _, owned := range clients {
			owned.Destroy()
		}
		s.cache.Clear()
	})
}

type contextKDCTransport struct {
	ctx      context.Context
	override string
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
	candidates, err := kdcCandidatesContext(transport.ctx, realm, transport.override)
	if err != nil {
		return nil, err
	}
	response, _, _, err := raceForwardContext(transport.ctx, payload, candidates, realm, requestType, "udp")
	var protocolError messages.KRBError
	tooBig := err == nil && protocolError.Unmarshal(response) == nil && protocolError.ErrorCode == errorcode.KRB_ERR_RESPONSE_TOO_BIG
	if (err != nil || tooBig) && transport.ctx.Err() == nil {
		response, _, _, err = raceForwardContext(transport.ctx, payload, candidates, realm, requestType, "tcp")
	}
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
