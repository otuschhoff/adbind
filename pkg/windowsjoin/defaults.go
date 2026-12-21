package windowsjoin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/internal/serviceport"
)

const (
	defaultDiscoveryTimeout = 10 * time.Second
	maxDiscoverySRVRecords  = 128
)

type optionSources struct {
	domain func() (string, error)
	short  func() (string, error)
	paths  func(Options) (string, string, error)
	server func(context.Context, string) (string, error)
	prompt func(string) (string, error)
}

func resolveOptions(ctx context.Context, o Options, sources optionSources) (Options, error) {
	if ctx == nil {
		return Options{}, errors.New("join option resolution requires a context")
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return Options{}, fmt.Errorf("start Windows join option resolution: %w", ctxErr)
	}
	if o.Timeout != 0 && (o.Timeout < time.Second || o.Timeout > maxPlanTimeout) {
		return Options{}, errors.New("timeout must be between one second and five minutes")
	}
	if err := resolveDomainOption(ctx, &o, sources); err != nil {
		return Options{}, err
	}
	if err := resolveArtifactOptions(ctx, &o, sources); err != nil {
		return Options{}, err
	}
	if err := resolveAuthorityOption(ctx, &o, sources); err != nil {
		return Options{}, err
	}
	if o.Server == "" {
		server, err := defaultServer(ctx, o, sources)
		if err != nil {
			return Options{}, err
		}
		o.Server = server
	}
	o.Server = strings.ToLower(strings.TrimSuffix(o.Server, "."))
	if err := ctx.Err(); err != nil {
		return Options{}, fmt.Errorf("finish Windows join option resolution: %w", err)
	}
	return o, nil
}

func resolveDomainOption(ctx context.Context, o *Options, sources optionSources) error {
	if o.Domain == "" {
		domain, err := defaultDomain(ctx, sources)
		if err != nil {
			return err
		}
		o.Domain = domain
	}
	o.Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(o.Domain), "."))
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("resolve Windows join domain: %w", err)
	}
	if !dnsName(o.Domain) {
		return errors.New("a valid AD DNS domain is required; use --domain")
	}
	return nil
}

func resolveArtifactOptions(ctx context.Context, o *Options, sources optionSources) error {
	if o.Resume == "" {
		if err := setNewAccountDefaults(o, sources); err != nil {
			return err
		}
	}
	if o.OwnershipRecord == "" || o.Resume == "" && o.Keytab == "" {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("resolve Windows provisioning artifact paths: %w", err)
		}
		keytab, ownership, err := sources.paths(*o)
		if err != nil {
			return fmt.Errorf("resolve Windows provisioning artifact paths: %w", err)
		}
		o.Keytab, o.OwnershipRecord = keytab, ownership
	}
	return nil
}

func resolveAuthorityOption(ctx context.Context, o *Options, sources optionSources) error {
	if o.User == "" {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("prompt for delegated authority username: %w", err)
		}
		var err error
		o.User, err = sources.prompt("Delegated AD authority username (not a password): ")
		if err != nil {
			return fmt.Errorf("read delegated authority username: %w", err)
		}
	}
	o.User = strings.TrimSpace(o.User)
	if o.User == "" || len(o.User) > maxAuthorityLen || strings.ContainsAny(o.User, "\x00\r\n") {
		return errors.New("a delegated authority username is required; use --user")
	}
	return qualifyAuthority(o)
}

func qualifyAuthority(o *Options) error {
	switch {
	case !strings.ContainsAny(o.User, "@\\"):
		o.User += "@" + strings.ToUpper(o.Domain)
	case strings.Contains(o.User, "@"):
		name, realm, _ := strings.Cut(o.User, "@")
		if name == "" || realm == "" || strings.ContainsAny(realm, "@\\") || strings.Contains(name, "\\") {
			return errors.New("qualified username must have a nonempty name and realm")
		}
	default:
		domain, name, _ := strings.Cut(o.User, "\\")
		if domain == "" || name == "" || strings.Contains(name, "\\") {
			return errors.New("down-level username must have a nonempty domain and name")
		}
	}
	if len(o.User) > maxAuthorityLen {
		return errors.New("qualified authority username exceeds 256 bytes; specify --user")
	}
	return nil
}

func defaultDomain(ctx context.Context, sources optionSources) (string, error) {
	domain, err := sources.domain()
	if err != nil {
		return "", fmt.Errorf("read Windows host DNS domain: %w", err)
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return "", fmt.Errorf("check Windows host DNS domain: %w", contextErr)
	}
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if dnsName(domain) {
		return domain, nil
	}
	domain, err = sources.prompt("AD DNS domain (host DNS domain unavailable or unsuitable): ")
	if err != nil {
		return "", fmt.Errorf("read AD DNS domain: %w", err)
	}
	return domain, nil
}

func setNewAccountDefaults(o *Options, sources optionSources) error {
	if o.Account == "" {
		short, err := sources.short()
		if err != nil {
			return fmt.Errorf("read Windows host short name: %w", err)
		}
		o.Account = "_" + strings.ToUpper(short) + "$"
		if short == "" || !accountName.MatchString(o.Account) {
			return errors.New("default _SHORTNAME$ account is unavailable, exceeds 15 characters before $ or has unsupported characters; specify --account without truncating the host identity")
		}
	}
	if o.OU == "" {
		o.OU = "CN=Computers,DC=" + strings.ReplaceAll(o.Domain, ".", ",DC=")
	}
	return nil
}

func defaultServer(ctx context.Context, o Options, sources optionSources) (string, error) {
	if ctx == nil {
		return "", errors.New("join server discovery requires a context")
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("start Windows join server discovery: %w", err)
	}
	wait := defaultDiscoveryTimeout
	if o.Timeout != 0 && o.Timeout < wait {
		wait = o.Timeout
	}
	discovery, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	server, err := sources.server(discovery, o.Domain)
	if err != nil {
		return "", fmt.Errorf("discover Windows join server: %w", err)
	}
	if deadlineErr := discovery.Err(); deadlineErr != nil {
		return "", fmt.Errorf("finish Windows join server discovery: %w", deadlineErr)
	}
	return server, nil
}

func discoverServer(ctx context.Context, domain string, lookup func(context.Context, string, string, string) (string, []*net.SRV, error)) (string, error) {
	if ctx == nil {
		return "", errors.New("domain controller SRV lookup requires a context")
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("look up domain controller SRV records: %w", err)
	}
	_, records, err := lookup(ctx, "ldap", "tcp", "dc._msdcs."+domain)
	if err != nil {
		return "", errors.Join(errors.New("DC DNS discovery failed; specify --server"), err)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("process domain controller SRV records: %w", err)
	}
	if len(records) > maxDiscoverySRVRecords {
		return "", errors.New("DC DNS discovery exceeds its record bound; specify --server")
	}
	var chosen *net.SRV
	for _, record := range records {
		if record == nil {
			continue
		}
		target := strings.ToLower(strings.TrimSuffix(record.Target, "."))
		if record.Port != serviceport.LDAP || !dnsName(target) || !strings.HasSuffix(target, "."+domain) {
			continue
		}
		if chosen == nil || record.Priority < chosen.Priority {
			chosen = record
		}
	}
	if chosen == nil {
		return "", errors.New("domain DNS has no usable in-domain LDAP DC SRV target on port 389; specify --server")
	}
	return strings.ToLower(strings.TrimSuffix(chosen.Target, ".")), nil
}
