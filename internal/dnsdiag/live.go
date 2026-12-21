package dnsdiag

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	sdkdns "github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/adbind/internal/diagoutput"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/logging"
)

const (
	successReport         = "\nDNS lifecycle test completed successfully!\n"
	queryTimeout          = 500 * time.Millisecond
	clientCloseTimeout    = time.Second
	trustedDiscoveryDelay = 100 * time.Millisecond
	defaultDomainDelayMS  = 1000
	defaultSiteDelayMS    = 3000
	defaultTrustDelayMS   = 2000
	siteName              = "DEFAULT-SITE"
)

type lookupSRV func(context.Context, string) (string, []*net.SRV, error)

type lifecycle struct {
	logger *logging.Logger

	joined, trusted                string
	bootstrap, domain, site, trust []string
	domainAt, siteAt, trustAt      time.Duration
}

type liveStage struct {
	name, domain, service string
	at                    time.Duration
	afterPrevious         time.Duration
	update                func() error
	want                  []string
}

func newLiveTestCmd(logger *logging.Logger, loadOS func() []string) *cobra.Command {
	opts := liveOptions{logger: logger}
	cmd := &cobra.Command{
		Use:   "live-test",
		Short: "Test DNS subsystem with a five-stage lifecycle",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			opts.bootstrapSet = cmd.Flags().Changed("bootstrap-dns")
			plan, err := opts.prepare(ctx, loadOS)
			if err != nil {
				return err
			}
			return plan.run(ctx, cmd.OutOrStdout(), func(tiers *dns.ServerTierManager) lookupSRV {
				return freshLookup(logger, tiers)
			})
		},
	}
	flags := cmd.Flags()
	flags.StringVarP(&opts.path, "config", "c", "config.yaml", "Path to config.yaml")
	flags.StringVar(&opts.bootstrap, "bootstrap-dns", "", "Bootstrap DNS IP endpoints (overrides OS DNS)")
	flags.StringVar(&opts.domain, "all-dc", "", "Required comma-separated joined-domain DNS IP endpoints")
	flags.StringVar(&opts.site, "pref-dc", "", "Comma-separated site DNS IP endpoints (metadata only)")
	flags.StringVar(&opts.trusted, "trust-dom", "", "Trusted domain to test")
	flags.StringVar(&opts.trust, "trust-dom-all-dc", "", "Comma-separated trusted-domain DNS IP endpoints")
	flags.Int64Var(&opts.domainMS, "dc-delay-ms", defaultDomainDelayMS, "Earliest start of domain DC stage (milliseconds after bootstrap)")
	flags.Int64Var(&opts.siteMS, "pref-dc-delay-ms", defaultSiteDelayMS, "Earliest start of site stage (milliseconds after bootstrap)")
	flags.Int64Var(&opts.trustMS, "trust-dom-delay-ms", defaultTrustDelayMS, "Earliest start of trusted stage (milliseconds after bootstrap)")
	return cmd
}

func (p lifecycle) stages(tiers *dns.ServerTierManager) []liveStage {
	stages := []liveStage{
		{name: "Stage 1: Bootstrap", domain: p.joined, service: "_ldap", want: p.bootstrap},
		{
			name: "Stage 2: Domain DC Discovery", domain: p.joined, service: "_ldap", at: p.domainAt, want: p.domain,
			update: func() error { tiers.SetDomainServers(p.joined, p.domain); return nil },
		},
	}
	if len(p.site) > 0 {
		stages = append(stages, liveStage{
			name: "Stage 3: Site Metadata (domain routing unchanged)", domain: p.joined,
			service: "_kerberos", at: p.siteAt, want: p.domain,
			update: func() error {
				tiers.SetSiteServers(p.joined, siteName, p.site)
				if err := tiers.SetSitePreference(p.joined, siteName); err != nil {
					return fmt.Errorf("set site preference: %w", err)
				}
				if !slices.Equal(tiers.SiteServers(p.joined, siteName), p.site) {
					return errors.New("site server metadata does not match configured endpoints")
				}
				return nil
			},
		})
	}
	if p.trusted != "" {
		before := p.bootstrap
		if strings.HasSuffix(p.trusted, "."+p.joined) {
			before = p.domain // A child matches its joined parent until configured explicitly.
		}
		stages = append(stages,
			liveStage{name: "Stage 4: Trusted Domain Before Discovery", domain: p.trusted, service: "_ldap", at: p.trustAt, want: before},
			liveStage{
				name: "Stage 5: Trusted Domain Discovery", domain: p.trusted, service: "_ldap",
				want: p.trust, afterPrevious: trustedDiscoveryDelay,
				update: func() error {
					tiers.SetDomainServers(p.trusted, p.trust)
					return verifyPlan(tiers, srvName("_ldap", p.joined), p.domain)
				},
			})
	}
	return stages
}

func (p lifecycle) run(ctx context.Context, out io.Writer, newLookup func(*dns.ServerTierManager) lookupSRV) error {
	if err := cancellation(ctx); err != nil {
		return err
	}
	tiers := dns.NewServerTierManager(p.logger, 0)
	tiers.SetOSServers(p.bootstrap)
	start := time.Now()
	for i, stage := range p.stages(tiers) {
		due := start.Add(stage.at)
		if stage.afterPrevious > 0 {
			due = time.Now().Add(stage.afterPrevious)
		}
		if err := stage.run(ctx, out, due, tiers, newLookup); err != nil {
			return fmt.Errorf("%s: %w", stage.name, err)
		}
		if i == 0 {
			start = time.Now()
		}
	}
	return writeReport(ctx, out, successReport)
}

func (s liveStage) run(
	ctx context.Context,
	out io.Writer,
	due time.Time,
	tiers *dns.ServerTierManager,
	newLookup func(*dns.ServerTierManager) lookupSRV,
) error {
	if err := waitUntil(ctx, due); err != nil {
		return err
	}
	if s.update != nil {
		if err := s.update(); err != nil {
			return err
		}
	}
	name := srvName(s.service, s.domain)
	if err := verifyPlan(tiers, name, s.want); err != nil {
		return err
	}
	report := fmt.Sprintf("\n%s\n   Query: %s\n   Servers: %v\n", s.name, name, s.want)
	if err := writeReport(ctx, out, report); err != nil {
		return err
	}
	return queryStage(ctx, out, name, newLookup(tiers))
}

func srvName(service, domain string) string { return service + "._tcp.dc._msdcs." + domain + "." }

func verifyPlan(tiers *dns.ServerTierManager, name string, servers []string) error {
	preferred, fallback, _ := tiers.LookupPlanWithReason(name)
	if !slices.Equal(preferred, servers) || len(fallback) != 0 {
		return fmt.Errorf("lookup plan for %s: got %v (fallback %v), want %v", name, preferred, fallback, servers)
	}
	return nil
}

func freshLookup(appLogger *logging.Logger, tiers *dns.ServerTierManager) lookupSRV {
	// Each stage must test its own route using a fresh, cache-free ad/dns client.
	return func(ctx context.Context, name string) (string, []*net.SRV, error) {
		preferred, _, _ := tiers.LookupPlanWithReason(name)
		servers, err := parseAddrPorts(preferred)
		if err != nil {
			return "", nil, err
		}
		return lookupSRVWithSDK(ctx, name, servers, diagnosticDNSOptions(appLogger, nil, nil))
	}
}

func diagnosticDNSOptions(
	appLogger *logging.Logger,
	hooks *observe.Hooks,
	summary func(context.Context, sdkdns.SummaryEvent),
) sdkdns.Options {
	opts := sdkdns.Options{
		Timeout:        queryTimeout,
		AttemptTimeout: queryTimeout,
		Hooks: observe.Hooks{
			Exchange: func(_ context.Context, event observe.ExchangeEvent) {
				if appLogger != nil {
					appLogger.Debugf("DNS exchange protocol=%s request=%s server=%s address=%s transport=%s outcome=%s reason=%s duration=%s",
						event.Protocol, event.Request, event.Server, event.Address, event.Transport, event.Outcome, event.Reason, event.Duration)
				}
			},
		},
		SummaryContext: func(ctx context.Context, event sdkdns.SummaryEvent) {
			if appLogger != nil {
				appLogger.Debugf("DNS summary operation=%s purpose=%s name=%s type=%s outcome=%s attempts=%d servers=%d duration=%s",
					event.Operation, event.Purpose, event.Name, event.Type, event.Outcome, event.Attempts, event.ServersQueried, event.Duration)
			}
			if summary != nil {
				summary(ctx, event)
			}
		},
	}
	if hooks != nil {
		opts.Hooks = opts.Hooks.WithDiagnostics(*hooks)
	}
	return opts
}

func parseAddrPorts(endpoints []string) ([]netip.AddrPort, error) {
	servers := make([]netip.AddrPort, 0, len(endpoints))
	for _, raw := range endpoints {
		ap, err := netip.ParseAddrPort(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid DNS server endpoint %q: %w", raw, err)
		}
		servers = append(servers, ap)
	}
	return servers, nil
}

func lookupSRVWithSDK(ctx context.Context, name string, servers []netip.AddrPort, opts sdkdns.Options) (string, []*net.SRV, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	opts.Servers = servers
	client, err := sdkdns.New(opts)
	if err != nil {
		return "", nil, fmt.Errorf("create SDK DNS client: %w", err)
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), clientCloseTimeout)
		defer cancel()
		_ = client.Close(closeCtx)
	}()
	result, err := client.LookupSRV(ctx, name)
	if err != nil {
		if errors.Is(err, sdkdns.ErrNotFound) {
			return "", nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		}
		if errors.Is(err, sdkdns.ErrNoData) {
			return "", nil, &net.DNSError{Err: "no usable SRV records", Name: name, IsNotFound: true}
		}
		return "", nil, fmt.Errorf("SDK DNS SRV lookup: %w", err)
	}
	records := make([]*net.SRV, 0, len(result.Records))
	for _, rec := range result.Records {
		records = append(records, &net.SRV{
			Target:   rec.Target,
			Port:     rec.Port,
			Priority: rec.Priority,
			Weight:   rec.Weight,
		})
	}
	return result.Canonical, records, nil
}

func queryStage(ctx context.Context, out io.Writer, name string, lookup lookupSRV) error {
	queryCtx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if err := cancellation(queryCtx); err != nil {
		return err
	}
	cname, records, err := lookup(queryCtx, name)
	if queryErr := errors.Join(err, cancellation(queryCtx)); queryErr != nil {
		return fmt.Errorf("lookup SRV %s: %w", name, queryErr)
	}
	var report strings.Builder
	if cname != "" && cname != name {
		fmt.Fprintf(&report, "   CNAME: %q\n", cname)
	}
	count := 0
	for _, record := range records {
		if record == nil || record.Target == "." || record.Target == "" || record.Port == 0 {
			continue
		}
		count++
		fmt.Fprintf(&report, "   SRV %q:%d (priority=%d, weight=%d)\n",
			record.Target, record.Port, record.Priority, record.Weight)
	}
	if count == 0 {
		return fmt.Errorf("lookup SRV %s: %w", name, &net.DNSError{
			Err: "no usable SRV records", Name: name, IsNotFound: true,
		})
	}
	return writeReport(ctx, out, report.String())
}

func waitUntil(ctx context.Context, due time.Time) error {
	if err := cancellation(ctx); err != nil {
		return err
	}
	if delay := time.Until(due); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
	}
	return cancellation(ctx)
}

func cancellation(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	err := ctx.Err()
	if err == nil {
		return nil
	}
	cause := context.Cause(ctx)
	if errors.Is(cause, err) {
		return fmt.Errorf("DNS diagnostic canceled: %w", cause)
	}
	return fmt.Errorf("DNS diagnostic canceled: %w", errors.Join(err, cause))
}

func writeReport(ctx context.Context, out io.Writer, report string) error {
	if err := diagoutput.WriteReport(ctx, out, report); err != nil {
		return fmt.Errorf("write DNS diagnostic output: %w", err)
	}
	return nil
}
