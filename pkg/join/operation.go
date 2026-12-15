package join

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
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

const joinOperationBudget = 2 * time.Minute

type joinDirectoryDialer struct {
	logger   *logging.Logger
	resolver *dns.CachingResolver
}

func (d joinDirectoryDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("split join LDAP address: %w", err)
	}
	addresses := []string{host}
	if net.ParseIP(host) == nil {
		resolver := d.resolver
		if resolver == nil {
			resolver = dns.NewResolverWithOptions(d.logger, dns.ResolverOptions{
				NegativeTTL: 60 * time.Minute, FallbackWait: 20 * time.Millisecond,
			})
		}
		addresses, err = resolver.LookupHost(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve join LDAP host: %w", err)
		}
	}
	if len(addresses) == 0 || len(addresses) > 16 {
		return nil, errors.New("join LDAP address lookup must produce 1-16 numeric addresses")
	}
	var failures error
	for _, host := range addresses {
		if net.ParseIP(host) == nil {
			return nil, errors.New("join LDAP resolver returned a non-numeric address")
		}
		dialer := net.Dialer{Timeout: 2 * time.Second, Control: d.resolver.LoopGuard().Control}
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
		if err == nil {
			return conn, nil
		}
		failures = errors.Join(failures, err)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("dial join LDAP endpoint: %w", ctxErr)
		}
	}
	return nil, failures
}

type administrativeBindFailure struct{ cause error }

func (e *administrativeBindFailure) Error() string {
	if result, ok := errors.AsType[*ldap.Error](e.cause); ok {
		return fmt.Sprintf("administrative Bind failed over verified TLS (LDAP result %d); no password retry or plaintext fallback", result.ResultCode)
	}
	return "administrative Bind failed over verified TLS; no password retry or plaintext fallback"
}

func (e *administrativeBindFailure) Unwrap() error { return e.cause }

type operationDirectory struct {
	ctx  context.Context
	conn *ldap.Conn
	tx   *joinTransaction
}

func (d operationDirectory) Search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	bounded := *request
	if bounded.SizeLimit == 0 || bounded.SizeLimit > 256 {
		bounded.SizeLimit = 256
	}
	if bounded.TimeLimit == 0 || bounded.TimeLimit > 5 {
		bounded.TimeLimit = 5
	}
	result, err := ldaputil.SearchBounded(d.ctx, d.conn, &bounded, ldaptransport.ProxyFrameLimit)
	if err != nil {
		return result, fmt.Errorf("search join directory: %w", err)
	}
	return result, nil
}

func (d operationDirectory) Add(request *ldap.AddRequest) error {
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
	stopCancel := closeOnCancel(ctx, conn)
	return func() {
		cancelCloseErr := stopCancel()
		closeErr := conn.Close()
		if closeErr != nil {
			closeErr = fmt.Errorf("close join LDAP connection: %w", closeErr)
		}
		if cleanupErr := errors.Join(cancelCloseErr, closeErr); cleanupErr != nil {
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
		closeTimeout      = 5 * time.Second
	)
	creds, err := newJoinCredentials(appLogger, opts, candidate, preferredKDC)
	if err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), closeTimeout)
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
