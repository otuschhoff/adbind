// The combined consumer checks how the public DNS, Kerberos, and LDAP APIs work together.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/ldap/v3"
)

func run() (result error) {
	qualify := len(os.Args) == 5 && os.Args[4] == "--qualify"
	if len(os.Args) != 4 && !qualify {
		return errors.New("explicit keytab, CA and private DNS required")
	}
	options, setupErr := combinedOptions(os.Args[1], os.Args[2], os.Args[3])
	if setupErr != nil {
		return setupErr
	}
	first, firstErr := adclient.NewAD(options)
	if firstErr != nil {
		return firstErr //nolint:wrapcheck // Preserve the combined command's SDK diagnostic.
	}
	second, secondErr := adclient.NewAD(options)
	if secondErr != nil {
		return errors.Join(secondErr, first.Close(context.Background()))
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		result = errors.Join(result, first.Close(ctx), second.Close(ctx))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return checkCombined(ctx, first, second, options, qualify)
}

func checkCombined(ctx context.Context, first, second *adclient.Client, options adclient.ADOptions, qualify bool) error {
	if err := checkIndependentReads(ctx, first, second); err != nil {
		return err
	}
	sharedDNS, dnsErr := first.DNS()
	if dnsErr != nil {
		return dnsErr //nolint:wrapcheck // Preserve the combined command's SDK diagnostic.
	}
	if err := checkSharedReads(ctx, first, sharedDNS); err != nil {
		return err
	}
	if qualify {
		if os.Geteuid() <= 0 {
			return errors.New("qualification requires an explicitly non-root process")
		}
		old, acquireErr := first.Credentials().Acquire(ctx)
		if acquireErr != nil {
			return acquireErr //nolint:wrapcheck // Preserve the combined command's SDK diagnostic.
		}
		defer old.Release()
		if err := checkReplacement(ctx, first, old); err != nil {
			return err
		}
	}
	if err := checkRecipientErrors(ctx, first); err != nil {
		return err
	}
	if err := checkOwnerClose(ctx, first, second, sharedDNS); err != nil {
		return err
	}
	return checkCloseFailure(ctx, options)
}

func combinedOptions(keytab, caFile, dnsAddress string) (adclient.ADOptions, error) {
	trust, trustErr := adclient.NewTrust(adclient.TrustPolicy{CAFile: caFile})
	if trustErr != nil {
		return adclient.ADOptions{}, trustErr //nolint:wrapcheck // Preserve the original CA diagnostic at the CLI boundary.
	}
	bootstrap, parseErr := netip.ParseAddrPort(dnsAddress)
	if parseErr != nil {
		return adclient.ADOptions{}, parseErr //nolint:wrapcheck // Preserve the original address diagnostic at the CLI boundary.
	}
	return adclient.ADOptions{
		DNS: addns.Options{
			Domain: "example.test", Bootstrap: []netip.AddrPort{bootstrap}, RecursionProbeZone: "external.test", MinSpacing: time.Millisecond,
			DNS: dns.Options{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != bootstrap.String() && address != "127.0.0.1:53" {
					return nil, fmt.Errorf("unexpected private DNS endpoint %s", address)
				}
				return (&net.Dialer{}).DialContext(ctx, network, bootstrap.String())
			}},
		},
		Credentials: kerberos.Options{Realm: "EXAMPLE.TEST", Principal: "MACHINE$@EXAMPLE.TEST", Keytab: keytab},
		Trust:       trust, Protection: "tls",
	}, nil
}

func readRecipient(ctx context.Context, owner *adclient.Client, account string) (string, error) {
	user, err := owner.Users().FindBySAM(ctx, account)
	if err != nil {
		return "", err //nolint:wrapcheck // Callers classify and contextualize the SDK recipient error.
	}
	return user.CanonicalMail() //nolint:wrapcheck // Callers classify and contextualize the SDK mail error.
}

func checkIndependentReads(ctx context.Context, first, second *adclient.Client) error {
	var workers sync.WaitGroup
	failures := make(chan error, 2)
	for _, owner := range []*adclient.Client{first, second} {
		workers.Go(func() {
			value, err := readRecipient(ctx, owner, "alice")
			if err != nil || value != "alice@example.test" {
				failures <- errors.Join(errors.New("independent recipient lookup failed"), err)
			}
		})
	}
	workers.Wait()
	close(failures)
	var result error
	for err := range failures {
		result = errors.Join(result, err)
	}
	return result
}

func checkSharedReads(ctx context.Context, first *adclient.Client, sharedDNS *addns.Client) error {
	hosts, err := sharedDNS.LookupHost(ctx, "dc.example.test")
	if err != nil || len(hosts.Addresses) != 1 || hosts.Addresses[0].String() != "127.0.0.1" {
		return errors.Join(errors.New("shared AD DNS lookup failed"), err)
	}
	lease, err := first.Credentials().Acquire(ctx)
	if err != nil {
		return err //nolint:wrapcheck // Preserve the combined command's SDK diagnostic.
	}
	ticket, err := lease.ServiceTicket(ctx, "ldap/dc.example.test")
	lease.Release()
	if err != nil || ticket.Service != "ldap/dc.example.test" || ticket.Realm != "EXAMPLE.TEST" || !ticket.Expires.After(time.Now()) {
		return errors.Join(errors.New("shared ticket metadata failed"), err)
	}
	request := ldap.NewSearchRequest("DC=example,DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 0, false,
		"(sAMAccountName=alice)", []string{"mail"}, nil)
	rows, err := first.Search(ctx, request)
	if err != nil || len(rows) != 1 || request.Filter != "(sAMAccountName=alice)" || len(request.Controls) != 0 {
		return errors.Join(errors.New("raw LDAP search failed or mutated request"), err)
	}
	group, err := first.Groups().FindBySAM(ctx, "admins")
	if err != nil || group.SAMAccountName != "admins" {
		return errors.Join(errors.New("typed group lookup failed"), err)
	}
	if value, readErr := readRecipient(ctx, first, "primary"); readErr != nil || value != "Primary@example.test" {
		return errors.Join(errors.New("primary SMTP precedence failed"), readErr)
	}
	return nil
}

func checkReplacement(ctx context.Context, first *adclient.Client, old *kerberos.Lease) error {
	if err := qualificationHandoff(os.Stdin, os.Stdout, os.Geteuid()); err != nil {
		return err
	}
	refreshed, refreshErr := first.Refresh(ctx)
	if refreshErr != nil || len(refreshed.LDAP.Candidates) != 1 || refreshed.LDAP.Candidates[0].FQDN != "dc2.example.test" ||
		len(refreshed.Kerberos.Candidates) != 1 || refreshed.Kerberos.Candidates[0].FQDN != "dc2.example.test" {
		return errors.Join(errors.New("combined endpoint refresh failed"), refreshErr)
	}
	if err := checkReplacementCredentials(ctx, first); err != nil {
		return err
	}
	if _, err := old.ServiceTicket(ctx, "ldap/dc.example.test"); !errors.Is(err, kerberos.ErrCredentialsChanged) {
		return errors.Join(errors.New("old credential generation was not retired"), err)
	}
	old.Release()
	if value, err := readRecipient(ctx, first, "alice"); err != nil || value != "alice@example.test" {
		return errors.Join(errors.New("replacement LDAP endpoint failed"), err)
	}
	return nil
}

func qualificationHandoff(input io.Reader, output io.Writer, uid int) error {
	if _, err := fmt.Fprintf(output, "combined qualification ready uid=%d\n", uid); err != nil {
		return fmt.Errorf("write qualification readiness: %w", err)
	}
	reply, readErr := bufio.NewReader(input).ReadString('\n')
	if readErr != nil || strings.TrimSpace(reply) != "continue" {
		return errors.Join(errors.New("external fixture handoff failed"), readErr)
	}
	return nil
}

func checkReplacementCredentials(ctx context.Context, first *adclient.Client) error {
	current, acquireErr := first.Credentials().Acquire(ctx)
	if acquireErr != nil {
		return acquireErr //nolint:wrapcheck // Preserve the combined command's SDK diagnostic.
	}
	currentTicket, ticketErr := current.ServiceTicket(ctx, "ldap/dc2.example.test")
	security, securityErr := current.NewSecurityContext(ctx, "ldap/dc2.example.test")
	current.Release()
	if securityErr == nil {
		securityErr = security.DeleteSecContext()
	}
	if err := errors.Join(ticketErr, securityErr); err != nil || currentTicket.Service != "ldap/dc2.example.test" {
		return errors.Join(errors.New("replacement credential ticket/context failed"), err)
	}
	return nil
}

func checkRecipientErrors(ctx context.Context, first *adclient.Client) error {
	for _, scenario := range []struct {
		account string
		want    error
	}{
		{"missing", directory.ErrNotFound},
		{"duplicate", directory.ErrAmbiguous},
		{"missingmail", directory.ErrMissingAttribute},
		{"multimail", directory.ErrAmbiguousAttribute},
		{"multiprimary", directory.ErrAmbiguousAttribute},
		{"badproxy", directory.ErrInvalidMail},
		{"rangedproxy", directory.ErrIncompleteAttribute},
	} {
		if _, err := readRecipient(ctx, first, scenario.account); !errors.Is(err, scenario.want) {
			return errors.Join(fmt.Errorf("wrong outcome for %s", scenario.account), err)
		}
	}
	if _, err := readRecipient(ctx, first, "outage"); err == nil || errors.Is(err, directory.ErrNotFound) {
		return errors.New("partial outage became a recipient or not-found")
	}
	return nil
}

func checkOwnerClose(ctx context.Context, first, second *adclient.Client, sharedDNS *addns.Client) error {
	if err := first.Close(ctx); err != nil {
		return err //nolint:wrapcheck // Preserve the combined command's SDK diagnostic.
	}
	if _, err := sharedDNS.LookupHost(ctx, "dc.example.test"); !errors.Is(err, addns.ErrClosed) {
		return errors.Join(errors.New("owned DNS remained open"), err)
	}
	if _, err := first.Credentials().Acquire(ctx); !errors.Is(err, kerberos.ErrClosed) {
		return errors.Join(errors.New("owned credentials remained open"), err)
	}
	if value, err := readRecipient(ctx, second, "alice"); err != nil || value != "alice@example.test" {
		return errors.Join(errors.New("closing first owner affected second"), err)
	}
	return nil
}

func checkCloseFailure(ctx context.Context, options adclient.ADOptions) error {
	cause := errors.New("synthetic downstream connection cleanup failure")
	options.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		connection, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err //nolint:wrapcheck // The injected dialer changes close only; preserve the underlying dial error.
		}
		return failingClose{connection, cause}, nil
	}
	faulty, setupErr := adclient.NewAD(options)
	if setupErr != nil {
		return setupErr //nolint:wrapcheck // Preserve the combined command's SDK diagnostic.
	}
	if _, err := readRecipient(ctx, faulty, "alice"); err != nil {
		return errors.Join(err, faulty.Close(ctx))
	}
	if err := faulty.Close(ctx); !errors.Is(err, cause) {
		return errors.Join(errors.New("downstream cleanup failure hidden"), err)
	}
	return nil
}

type failingClose struct {
	net.Conn
	cause error
}

func (connection failingClose) Close() error {
	return errors.Join(connection.Conn.Close(), connection.cause)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if _, err := fmt.Fprintln(os.Stdout, "independent combined AD consumer passed"); err != nil {
		fmt.Fprintln(os.Stderr, "write combined consumer result:", err)
		os.Exit(1)
	}
}
