package adcli

import (
	"fmt"
	"log/slog"
	"strings"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/observe"
)

// ClientConfig holds plain CLI-supplied Active Directory DNS, discovery,
// LDAP TLS trust, and observability settings used to build [adclient.ADOptions].
type ClientConfig struct {
	Domain        string
	DNSServers    []string
	DNSProbeZone  string
	LDAPCA        string
	Logger        *slog.Logger
	Hooks         observe.Hooks
	DNSSummary    func(dns.SummaryEvent)
	DNSDiagnostic func(addns.DiagnosticResult)
	Inventory     func(discovery.InventoryEvent)
}

// Build validates c, parses DNS bootstrap servers, loads verified LDAP TLS
// trust, and returns a ready-to-use [adclient.ADOptions] value.
func (c ClientConfig) Build(credentials kerberos.Options) (adclient.ADOptions, error) {
	domain, err := dns.NormalizeHostname(strings.TrimSpace(c.Domain))
	if err != nil {
		return adclient.ADOptions{}, fmt.Errorf("invalid AD domain: %w", err)
	}
	bootstrap, err := addns.ParseBootstrap(c.DNSServers)
	if err != nil {
		return adclient.ADOptions{}, fmt.Errorf("parse bootstrap DNS servers: %w", err)
	}
	trust, err := adclient.NewTrust(adclient.TrustPolicy{
		Protection: "tls",
		CAFile:     strings.TrimSpace(c.LDAPCA),
	})
	if err != nil {
		return adclient.ADOptions{}, fmt.Errorf("load LDAP TLS trust: %w", err)
	}

	hooks := c.Hooks
	if c.Logger != nil && hooks.Logger == nil {
		hooks.Logger = c.Logger
	}

	dnsOpts := addns.Options{
		Domain:              domain,
		Bootstrap:           bootstrap,
		QualificationPolicy: addns.QualificationOptimistic,
		RecursionProbeZone:  strings.TrimSpace(c.DNSProbeZone),
	}
	if len(bootstrap) > 0 {
		dnsOpts.BootstrapMethods = []addns.BootstrapMethod{addns.BootstrapExplicit}
	}
	if c.DNSDiagnostic != nil {
		dnsOpts.Diagnostics = addns.DiagnosticOptions{
			Enabled: true,
			Observe: c.DNSDiagnostic,
		}
	}

	credOpts := credentials
	credOpts.Hooks = credOpts.Hooks.InheritLogger(hooks, "kerberos").WithDiagnostics(hooks)

	discOpts := discovery.Options{
		Domain:    domain,
		Inventory: c.Inventory,
		Hooks:     hooks.InheritLogger(hooks, "discovery").WithDiagnostics(hooks),
	}

	return adclient.ADOptions{
		DNS:         dnsOpts,
		Discovery:   discOpts,
		Credentials: credOpts,
		Trust:       trust,
		Protection:  "tls",
		Hooks:       hooks,
		DNSSummary:  c.DNSSummary,
	}, nil
}
