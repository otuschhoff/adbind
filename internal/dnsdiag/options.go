package dnsdiag

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

const (
	maxDiagnosticServers     = 32 // The resolver schedules at most 32 servers per tier.
	maxDiagnosticConfigBytes = 1 << 20
	maxDNSNameLength         = 254
	maxDNSLabelLength        = 63
)

type liveOptions struct {
	logger *logging.Logger

	path, bootstrap, domain, site, trusted, trust string
	domainMS, siteMS, trustMS                     int64
	bootstrapSet                                  bool
}

func (o liveOptions) prepare(ctx context.Context, loadOS func() []string) (lifecycle, error) {
	if err := cancellation(ctx); err != nil {
		return lifecycle{logger: o.logger}, err
	}
	plan, err := o.parse()
	if err != nil {
		return lifecycle{logger: o.logger}, err
	}
	if cancelErr := cancellation(ctx); cancelErr != nil {
		return lifecycle{logger: o.logger}, cancelErr
	}
	joined, err := loadJoinedDomain(o.logger, o.path)
	if loadErr := errors.Join(err, cancellation(ctx)); loadErr != nil {
		return lifecycle{logger: o.logger}, loadErr
	}
	plan.joined = joined
	if plan.joined == plan.trusted {
		return lifecycle{logger: o.logger}, errors.New("trusted domain must differ from the joined domain")
	}
	if !o.bootstrapSet {
		plan.bootstrap = systemEndpoints(loadOS())
	}
	if err := cancellation(ctx); err != nil {
		return lifecycle{logger: o.logger}, err
	}
	if len(plan.bootstrap) == 0 {
		return lifecycle{logger: o.logger}, errors.New("no usable system DNS servers; supply --bootstrap-dns")
	}
	if len(plan.bootstrap) > maxDiagnosticServers {
		return lifecycle{logger: o.logger}, fmt.Errorf("too many system DNS servers; select up to %d with --bootstrap-dns", maxDiagnosticServers)
	}
	return plan, nil
}

func (o liveOptions) parse() (lifecycle, error) {
	stageDelays := [...]struct {
		flag string
		ms   int64
	}{
		{flag: "--dc-delay-ms", ms: o.domainMS},
		{flag: "--pref-dc-delay-ms", ms: o.siteMS},
		{flag: "--trust-dom-delay-ms", ms: o.trustMS},
	}
	for _, delay := range stageDelays {
		if delay.ms < 0 || delay.ms > math.MaxInt64/int64(time.Millisecond) {
			return lifecycle{logger: o.logger}, fmt.Errorf("%s must be a nonnegative representable duration", delay.flag)
		}
	}
	p := lifecycle{
		logger:   o.logger,
		domainAt: time.Duration(o.domainMS) * time.Millisecond,
		siteAt:   time.Duration(o.siteMS) * time.Millisecond,
		trustAt:  time.Duration(o.trustMS) * time.Millisecond,
	}
	var err error
	if o.trusted != "" {
		p.trusted, err = diagnosticDomain(o.trusted)
		if err != nil {
			return lifecycle{logger: o.logger}, fmt.Errorf("--trust-dom: %w", err)
		}
	}
	if p.trusted == "" && o.trust != "" {
		return lifecycle{logger: o.logger}, errors.New("--trust-dom-all-dc requires --trust-dom")
	}
	lists := [...]struct {
		flag, text string
		required   bool
		dest       *[]string
	}{
		{flag: "--all-dc", text: o.domain, required: true, dest: &p.domain},
		{flag: "--pref-dc", text: o.site, dest: &p.site},
		{flag: "--trust-dom-all-dc", text: o.trust, required: p.trusted != "", dest: &p.trust},
		{flag: "--bootstrap-dns", text: o.bootstrap, required: o.bootstrapSet, dest: &p.bootstrap},
	}
	for _, list := range lists {
		if list.text == "" && !list.required {
			continue
		}
		endpoints, err := parseEndpoints(list.text)
		if err != nil {
			return lifecycle{logger: o.logger}, fmt.Errorf("%s: %w", list.flag, err)
		}
		*list.dest = endpoints
	}
	return p, nil
}

func loadJoinedDomain(appLogger *logging.Logger, path string) (string, error) {
	data, err := netutil.ReadRegularFile(path, maxDiagnosticConfigBytes)
	if err != nil {
		return "", fmt.Errorf("read diagnostic configuration: %w", err)
	}
	defer clear(data)
	cfg, err := config.ParseOfflineConfigPlan(appLogger, data)
	if err != nil {
		return "", fmt.Errorf("invalid diagnostic configuration: %w", err)
	}
	domain, err := diagnosticDomain(cfg.Domain.DNSDomain)
	if err != nil {
		return "", fmt.Errorf("domain.dns_domain: %w", err)
	}
	return domain, nil
}

func diagnosticDomain(input string) (string, error) {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(input), "."))
	if domain == "" || len(srvName("_kerberos", domain)) > maxDNSNameLength {
		return "", errors.New("domain is empty or too long for a service query")
	}
	for label := range strings.SplitSeq(domain, ".") {
		if len(label) == 0 || len(label) > maxDNSLabelLength || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid DNS domain %q", input)
		}
		for _, c := range label {
			valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
			if !valid {
				return "", fmt.Errorf("invalid DNS domain %q", input)
			}
		}
	}
	return domain, nil
}

func parseEndpoints(input string) ([]string, error) {
	parts := strings.SplitN(input, ",", maxDiagnosticServers+1)
	if len(parts) > maxDiagnosticServers {
		return nil, fmt.Errorf("at most %d DNS endpoints are supported", maxDiagnosticServers)
	}
	seen := make(map[string]bool, len(parts))
	endpoints := make([]string, 0, len(parts))
	for _, part := range parts {
		endpoint, ok := diagnosticEndpoint(part)
		if !ok {
			return nil, fmt.Errorf("expected a unicast DNS IP endpoint, got %q", part)
		}
		if !seen[endpoint] {
			endpoints = append(endpoints, endpoint)
			seen[endpoint] = true
		}
	}
	return endpoints, nil
}

func systemEndpoints(servers []string) []string {
	seen := make(map[string]bool, len(servers))
	endpoints := make([]string, 0, len(servers))
	for _, server := range servers {
		if endpoint, ok := diagnosticEndpoint(server); ok && !seen[endpoint] {
			endpoints = append(endpoints, endpoint)
			seen[endpoint] = true
		}
	}
	return endpoints
}

func diagnosticEndpoint(raw string) (string, bool) {
	text := strings.TrimSpace(raw)
	endpoint, err := netip.ParseAddrPort(text)
	if err != nil {
		ip, ipErr := netip.ParseAddr(text)
		if ipErr != nil {
			return "", false
		}
		endpoint = netip.AddrPortFrom(ip, serviceport.DNS)
	}
	ip := endpoint.Addr().Unmap()
	validIP := !ip.IsUnspecified() && !ip.IsMulticast() && ip != netip.AddrFrom4([4]byte{255, 255, 255, 255})
	if !validIP || endpoint.Port() == 0 {
		return "", false
	}
	return netip.AddrPortFrom(ip, endpoint.Port()).String(), true
}
