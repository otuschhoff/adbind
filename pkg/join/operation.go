package join

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

const (
	joinOperationBudget  = 2 * time.Minute
	joinCloseTimeout     = 5 * time.Second
	joinDialTimeout      = 2 * time.Second
	joinNegativeDNSTTL   = 60 * time.Minute
	joinFallbackDNSWait  = 20 * time.Millisecond
	maxJoinDialAddresses = 16
	maxJoinSearchEntries = 256
)

type joinDirectoryDialer struct {
	logger   *logging.Logger
	resolver *dns.CachingResolver
}

func (d joinDirectoryDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil {
		return nil, errors.New("join LDAP dial requires a context")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("split join LDAP address: %w", err)
	}
	resolver, addresses, err := d.resolveAddresses(ctx, host)
	if err != nil {
		return nil, err
	}
	var dialControl func(string, string, syscall.RawConn) error
	if resolver != nil && resolver.LoopGuard() != nil {
		dialControl = resolver.LoopGuard().Control
	}
	var failures error
	for _, target := range addresses {
		if net.ParseIP(target) == nil {
			return nil, errors.New("join LDAP resolver returned a non-numeric address")
		}
		dialer := net.Dialer{Timeout: joinDialTimeout, Control: dialControl}
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(target, port))
		if dialErr == nil {
			return conn, nil
		}
		failures = errors.Join(failures, dialErr)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("dial join LDAP endpoint: %w", ctxErr)
		}
	}
	return nil, failures
}

func (d joinDirectoryDialer) resolveAddresses(ctx context.Context, host string) (*dns.CachingResolver, []string, error) {
	resolver := d.resolver
	if net.ParseIP(host) != nil {
		return resolver, []string{host}, nil
	}
	if resolver == nil {
		resolver = dns.NewResolverWithOptions(d.logger, dns.ResolverOptions{
			NegativeTTL: joinNegativeDNSTTL, FallbackWait: joinFallbackDNSWait,
		})
	}
	addresses, err := resolver.LookupHost(ctx, host)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve join LDAP host: %w", err)
	}
	if len(addresses) == 0 || len(addresses) > maxJoinDialAddresses {
		return nil, nil, errors.New("join LDAP address lookup must produce 1-16 numeric addresses")
	}
	return resolver, addresses, nil
}

type administrativeBindFailure struct{ cause error }

func (e *administrativeBindFailure) Error() string {
	if e == nil {
		return ""
	}
	if result, ok := errors.AsType[*ldap.Error](e.cause); ok {
		return fmt.Sprintf("administrative Bind failed over verified TLS (LDAP result %d); no password retry or plaintext fallback", result.ResultCode)
	}
	return "administrative Bind failed over verified TLS; no password retry or plaintext fallback"
}

func (e *administrativeBindFailure) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

type operationDirectory struct {
	ctx  context.Context
	conn *ldap.Conn
	tx   *joinTransaction
}

func (d operationDirectory) Search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if request == nil {
		return nil, errors.New("join directory search requires a request")
	}
	bounded := *request
	if bounded.SizeLimit == 0 || bounded.SizeLimit > maxJoinSearchEntries {
		bounded.SizeLimit = maxJoinSearchEntries
	}
	if bounded.TimeLimit == 0 || bounded.TimeLimit > joinSearchTimeoutSec {
		bounded.TimeLimit = joinSearchTimeoutSec
	}
	result, err := ldaputil.SearchBounded(d.ctx, d.conn, &bounded, ldaptransport.ProxyFrameLimit)
	if err != nil {
		return result, fmt.Errorf("search join directory: %w", err)
	}
	return result, nil
}

func (d operationDirectory) Add(request *ldap.AddRequest) error {
	if request == nil || d.conn == nil || d.tx == nil {
		return errors.New("join directory add requires request, connection, and transaction")
	}
	d.tx.record.ObjectDN = request.DN
	for _, attribute := range request.Attributes {
		if attribute.Type == "description" && len(attribute.Vals) == 1 {
			d.tx.record.CreateMarker = attribute.Vals[0]
		}
	}
	if err := d.tx.intent(d.ctx, "create_attempted"); err != nil {
		return err
	}
	if err := d.conn.Add(request); err != nil {
		return errors.Join(d.ctx.Err(), err)
	}
	return errors.Join(d.tx.save("created"), d.ctx.Err())
}

func (d operationDirectory) Modify(request *ldap.ModifyRequest) error {
	if request == nil || d.conn == nil || d.tx == nil {
		return errors.New("join directory modify requires request, connection, and transaction")
	}
	if after, ok := strings.CutPrefix(request.DN, "<GUID="); ok {
		d.tx.record.ObjectGUID = strings.TrimSuffix(after, ">")
	}
	stage := "attributes"
	for _, change := range request.Changes {
		if change.Modification.Type == "unicodePwd" {
			stage = "password"
		}
	}
	if err := d.tx.intent(d.ctx, stage+"_attempted"); err != nil {
		return err
	}
	if err := d.conn.Modify(request); err != nil {
		return errors.Join(d.ctx.Err(), err)
	}
	return errors.Join(d.tx.save(stage+"_confirmed"), d.ctx.Err())
}

func closeOnCancel(ctx context.Context, conn *ldap.Conn) func() error {
	if ctx == nil || conn == nil {
		return func() error { return nil }
	}
	done := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() {
		done <- conn.Close()
	})
	return func() error {
		if stop() {
			return nil
		}
		closeErr := <-done
		if closeErr != nil {
			return fmt.Errorf("close canceled join LDAP connection: %w", closeErr)
		}
		return nil
	}
}

// closeDirectoryOnExit starts watching ctx now. Defer its returned cleanup.
func closeDirectoryOnExit(ctx context.Context, conn *ldap.Conn, resultErr *error) func() {
	if conn == nil {
		return func() {}
	}
	stopCancel := closeOnCancel(ctx, conn)
	return func() {
		cancelCloseErr := stopCancel()
		closeErr := conn.Close()
		if closeErr != nil {
			closeErr = fmt.Errorf("close join LDAP connection: %w", closeErr)
		}
		if cleanupErr := errors.Join(cancelCloseErr, closeErr); cleanupErr != nil && resultErr != nil {
			*resultErr = errors.Join(*resultErr, cleanupErr)
		}
	}
}

func joinObserveHooks(appLogger *logging.Logger) observe.Hooks {
	if appLogger == nil {
		return observe.Hooks{}
	}
	return observe.Hooks{Logger: appLogger.Slog()}
}

func joinKDCAddress(preferredKDC string) string {
	host := strings.TrimSpace(preferredKDC)
	if host == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(serviceport.Kerberos))
}

func joinRealm(opts *resolvedOptions) string {
	if opts.Realm != "" {
		return strings.ToUpper(opts.Realm)
	}
	return strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(opts.Domain), "."))
}

func newJoinCredentials(appLogger *logging.Logger, opts *resolvedOptions, keytabPath, preferredKDC string) (*kerberos.Credentials, error) {
	kdcAddr := joinKDCAddress(preferredKDC)
	if kdcAddr == "" {
		return nil, errors.New("join Kerberos verification requires an explicit KDC address")
	}
	dialer := joinDirectoryDialer{logger: appLogger, resolver: opts.resolver}
	creds, err := kerberos.New(kerberos.Options{
		Source:    kerberos.SourceKeytab,
		Keytab:    keytabPath,
		Principal: opts.ComputerPrincipal,
		Realm:     joinRealm(opts),
		KDCProvider: kerberos.KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{kdcAddr}, nil
		}),
		DialContext: dialer.DialContext,
		Hooks:       joinObserveHooks(appLogger),
	})
	if err != nil {
		return nil, fmt.Errorf("initialize candidate keytab verification: %w", err)
	}
	return creds, nil
}

func verifyCandidateTGT(ctx context.Context, appLogger *logging.Logger, opts *resolvedOptions, candidate, preferredKDC string) (err error) {
	const (
		maxVerifyAttempts = 5
		retryBackoff      = 2 * time.Second
	)
	creds, err := newJoinCredentials(appLogger, opts, candidate, preferredKDC)
	if err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), joinCloseTimeout)
		defer cancel()
		err = errors.Join(err, creds.Close(cleanup))
	}()
	for attempt := range maxVerifyAttempts {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("verify candidate TGT: %w", ctxErr)
		}
		lease, acquireErr := creds.Acquire(ctx)
		if acquireErr == nil {
			lease.Release()
			return nil
		}
		err = acquireErr
		if attempt < maxVerifyAttempts-1 {
			timer := time.NewTimer(retryBackoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return fmt.Errorf("wait to retry candidate TGT verification: %w", ctx.Err())
			case <-timer.C:
			}
		}
	}
	return err
}
