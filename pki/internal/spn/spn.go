// Package spn provides Kerberos SPN initialization with DNS CNAME-chain
// fallback when the KDC returns KDC_ERR_S_PRINCIPAL_UNKNOWN.
package spn

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	addns "github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/spnego"
)

const (
	dnsTimeout         = 2 * time.Second
	resolvConfPath     = "/etc/resolv.conf"
	maxCNAMECandidates = 16
	maxResolvConfBytes = 64 * 1024
)

// InitSPNEGO initializes a gokrb5 SPNEGO/Kerberos initiator for targetSPN.
// If the KDC rejects targetSPN with KDC_ERR_S_PRINCIPAL_UNKNOWN, it resolves
// the DNS CNAME chain for the hostname portion of targetSPN and tries each
// name in order from the first CNAME hop through the final A-record target.
func InitSPNEGO(
	ctx context.Context,
	cl *client.Client,
	targetSPN string,
	opts spnego.KRB5TokenAPREQOptions,
) (*spnego.SPNEGO, gssapi.ContextToken, string, error) {
	return initSPNEGOWithResolver(ctx, cl, targetSPN, opts, ResolveCNAMEChain)
}

type cnameResolverFunc func(ctx context.Context, host string) []string

func initSPNEGOWithResolver(
	ctx context.Context,
	cl *client.Client,
	targetSPN string,
	opts spnego.KRB5TokenAPREQOptions,
	resolveCNAME cnameResolverFunc,
) (*spnego.SPNEGO, gssapi.ContextToken, string, error) {
	if cl == nil {
		return nil, nil, targetSPN, errors.New("spn: kerberos client is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, nil, targetSPN, fmt.Errorf("spn: init SPNEGO canceled: %w", ctxErr)
	}
	s := spnego.NewInitiatorWithOptions(cl, targetSPN, opts)
	tok, err := s.InitSecContext()
	if err == nil {
		return s, tok, targetSPN, nil
	}
	if !IsPrincipalUnknownError(err) {
		return nil, nil, targetSPN, err
	}

	service, host, port, ok := splitSPN(targetSPN)
	if !ok || net.ParseIP(host) != nil {
		return nil, nil, targetSPN, err
	}

	candidates := resolveCNAME(ctx, host)
	if len(candidates) == 0 {
		return nil, nil, targetSPN, err
	}
	if len(candidates) > maxCNAMECandidates {
		candidates = candidates[:maxCNAMECandidates]
	}

	tried := make([]string, 1, 1+len(candidates))
	tried[0] = targetSPN
	for _, candHost := range candidates {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, targetSPN, fmt.Errorf("%w (canceled while trying SPN fallbacks: %w)", err, ctxErr)
		}
		candSPN := formatSPN(service, candHost, port)
		tried = append(tried, candSPN)

		candInit := spnego.NewInitiatorWithOptions(cl, candSPN, opts)
		candTok, candErr := candInit.InitSecContext()
		if candErr == nil {
			return candInit, candTok, candSPN, nil
		}
		if !IsPrincipalUnknownError(candErr) {
			return nil, nil, candSPN, candErr
		}
	}

	return nil, nil, targetSPN, fmt.Errorf("%w (tried SPNs: %s)", err, strings.Join(tried, ", "))
}

// IsPrincipalUnknownError reports whether err contains a Kerberos
// KDC_ERR_S_PRINCIPAL_UNKNOWN (code 7) error from the KDC.
func IsPrincipalUnknownError(err error) bool {
	krbErr, ok := errors.AsType[messages.KRBError](err)
	return ok && krbErr.ErrorCode == errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN
}

func splitSPN(spn string) (service, host, port string, ok bool) {
	service, rest, found := strings.Cut(spn, "/")
	if !found || service == "" || rest == "" {
		return "", "", "", false
	}
	if h, p, err := net.SplitHostPort(rest); err == nil {
		return service, h, p, h != ""
	}
	return service, rest, "", true
}

func formatSPN(service, host, port string) string {
	if port != "" {
		return service + "/" + net.JoinHostPort(host, port)
	}
	return service + "/" + host
}

// ResolveCNAMEChain resolves the DNS CNAME chain for host and returns each
// intermediate CNAME target through the final A-record owner name, in order,
// excluding the original host.
func ResolveCNAMEChain(ctx context.Context, host string) []string {
	servers, search := parseResolvConf(resolvConfPath)
	return resolveCNAMEChainWithServers(ctx, host, servers, search, net.DefaultResolver)
}

// ResolveCNAMEChainWithResolver resolves CNAME targets for host using resolver
// when non-nil (avoiding /etc/resolv.conf and net.DefaultResolver), or falls
// back to ResolveCNAMEChain when resolver is nil.
func ResolveCNAMEChainWithResolver(ctx context.Context, host string, resolver *net.Resolver) []string {
	if resolver == nil {
		return ResolveCNAMEChain(ctx, host)
	}
	return resolveCNAMEChainWithServers(ctx, host, nil, nil, resolver)
}

func resolveCNAMEChainWithServers(
	ctx context.Context,
	host string,
	servers []string,
	search []string,
	fallback *net.Resolver,
) []string {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil
	}
	orig := normalizeDNSName(host)
	if orig == "" {
		return nil
	}

	seen := map[string]struct{}{orig: {}}
	var chain []string

	// Build initial query names: exact host first, then search-domain qualified
	// variants if host is unqualified.
	queryNames := []string{orig}
	if !strings.Contains(orig, ".") {
		for _, dom := range search {
			if dom = normalizeDNSName(dom); dom != "" {
				queryNames = append(queryNames, orig+"."+dom)
			}
		}
	}

	if len(servers) > 0 {
		for _, qname := range queryNames {
			if ctx.Err() != nil {
				return chain
			}
			hops := walkCNAMEChain(ctx, qname, servers)
			for _, h := range hops {
				norm := normalizeDNSName(h)
				if norm == "" {
					continue
				}
				if _, dup := seen[norm]; dup {
					continue
				}
				seen[norm] = struct{}{}
				chain = append(chain, norm)
			}
			if len(chain) > 0 {
				break
			}
		}
	}

	// Fallback / supplement using the OS resolver in case /etc/resolv.conf is
	// unavailable or an alternate NSS/mDNS source provides the CNAME.
	if fallback != nil && ctx.Err() == nil {
		lookupCtx, cancel := context.WithTimeout(ctx, dnsTimeout)
		cname, err := fallback.LookupCNAME(lookupCtx, host)
		cancel()
		if err == nil {
			norm := normalizeDNSName(cname)
			if norm != "" {
				if _, dup := seen[norm]; !dup {
					seen[norm] = struct{}{}
					chain = append(chain, norm)
				}
			}
		}
	}

	return chain
}

func walkCNAMEChain(ctx context.Context, start string, servers []string) []string {
	qname, err := dnsmessage.NewName(strings.TrimSuffix(normalizeDNSName(start), ".") + ".")
	if err != nil {
		return nil
	}
	question := dnsmessage.Question{
		Name:  qname,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}

	for _, srv := range servers {
		if ctx.Err() != nil {
			return nil
		}
		queryCtx, cancel := context.WithTimeout(ctx, dnsTimeout)
		reply, err := addns.Exchange(queryCtx, srv, question, nil)
		cancel()
		if err != nil || reply == nil {
			continue
		}

		var out []string
		for _, ans := range reply.Answers {
			cname, ok := ans.Body.(*dnsmessage.CNAMEResource)
			if !ok || cname == nil {
				continue
			}
			if target := normalizeDNSName(cname.CNAME.String()); target != "" {
				out = append(out, target)
			}
		}
		return out
	}

	return nil
}

func parseResolvConf(path string) (servers []string, search []string) {
	f, err := os.Open(path) //nolint:gosec // Reads system /etc/resolv.conf or test fixture path.
	if err != nil {
		return nil, nil
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(io.LimitReader(f, maxResolvConfBytes))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "nameserver":
			servers = append(servers, fields[1])
		case "search":
			search = append(search, fields[1:]...)
		case "domain":
			search = append(search, fields[1])
		}
	}
	if sc.Err() != nil {
		return nil, nil
	}
	return servers, search
}

func normalizeDNSName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}
