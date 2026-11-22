package join

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

const joinOperationBudget = 2 * time.Minute

type joinDirectoryDialer struct{}

func (joinDirectoryDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addresses := []string{host}
	if net.ParseIP(host) == nil {
		ensureGlobalDNSResolver("")
		addresses, err = dns.GetResolver().LookupHost(ctx, host)
		if err != nil {
			return nil, err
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
		dialer := net.Dialer{Timeout: 2 * time.Second, Control: netutil.GuardLocalProxyDial}
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
		if err == nil {
			return conn, nil
		}
		failures = errors.Join(failures, err)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, failures
}

type administrativeBindFailure struct{ cause error }

func (e *administrativeBindFailure) Error() string {
	var result *ldap.Error
	if errors.As(e.cause, &result) {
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
	copy := *request
	if copy.SizeLimit == 0 || copy.SizeLimit > 256 {
		copy.SizeLimit = 256
	}
	if copy.TimeLimit == 0 || copy.TimeLimit > 5 {
		copy.TimeLimit = 5
	}
	return ldaputil.SearchBounded(d.ctx, d.conn, &copy, ldaptransport.ProxyFrameLimit)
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
	if strings.HasPrefix(request.DN, "<GUID=") {
		d.tx.record.ObjectGUID = strings.TrimSuffix(strings.TrimPrefix(request.DN, "<GUID="), ">")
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

func closeOnCancel(ctx context.Context, conn *ldap.Conn) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		conn.Close()
	})
	return func() {
		if !stop() {
			<-done
		}
	}
}

func verifyCandidateTGT(ctx context.Context, opts *resolvedOptions, candidate, preferredKDC string) (err error) {
	cfg := krb5.Config{Keytab: candidate, Principal: opts.ComputerPrincipal, DNSDomain: opts.Domain}
	service, err := krb5.NewMachineContextService(ctx, credentialbackend.Keytab, cfg, preferredKDC)
	if err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err = errors.Join(err, service.Shutdown(cleanup))
	}()
	for attempt := 0; attempt < 5; attempt++ {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		lease, _, acquireErr := service.AcquireClient(ctx, cfg, preferredKDC, true)
		if acquireErr == nil {
			lease.Release()
			return nil
		}
		err = acquireErr
		if attempt < 4 {
			timer := time.NewTimer(2 * time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	return err
}
