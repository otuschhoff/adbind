// Command admail resolves one bare mailbox using explicit AD DNS, trust and
// provisioned credentials. It does not send mail or authorize relaying.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
)

type recipientClient interface {
	FindUnique(context.Context, directory.Selector, []string) (*adclient.Entry, error)
	Close(context.Context) error
}

var errMailbox = directory.ErrInvalidMail

type cleanupError struct{ cause error }

func (err *cleanupError) Error() string { return "recipient cleanup failed: " + err.cause.Error() }
func (err *cleanupError) Unwrap() error { return err.cause }

//nolint:nonamedreturns // Deferred cleanup must suppress a successful value and retain both causes on failure.
func lookup(ctx context.Context, owner recipientClient, account string) (value string, resultErr error) {
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := owner.Close(cleanup); err != nil {
			value = ""
			resultErr = &cleanupError{errors.Join(resultErr, err)}
		}
	}()
	user, err := directory.NewUsers(owner).FindBySAM(ctx, account)
	if err != nil {
		return "", err //nolint:wrapcheck // Preserve the CLI diagnostic and error classification.
	}
	return user.CanonicalMail() //nolint:wrapcheck // Preserve the CLI diagnostic and error classification.
}

const (
	exitUsage     = 64
	exitTempFail  = 75
	lookupTimeout = 5 * time.Second
)

type admailArgs struct {
	domain, dns, realm, principal, keytab, ca, account string
}

func parseArgs(arguments []string, diagnostic io.Writer) (admailArgs, bool) {
	flags := flag.NewFlagSet("admail", flag.ContinueOnError)
	flags.SetOutput(diagnostic)
	domain := flags.String("domain", "", "explicit AD DNS domain")
	dns := flags.String("dns", "", "explicit numeric DNS server IP:port")
	realm := flags.String("realm", "", "explicit Kerberos realm")
	principal := flags.String("principal", "", "provisioned keytab principal")
	keytab := flags.String("keytab", "", "absolute existing keytab path (read only)")
	ca := flags.String("ca", "", "explicit trusted LDAP CA PEM file")
	if err := flags.Parse(arguments); err != nil {
		return admailArgs{}, false
	}
	if flags.NArg() != 1 || *domain == "" || *dns == "" || *realm == "" || *principal == "" || *keytab == "" || *ca == "" {
		_, _ = fmt.Fprintln(diagnostic, "explicit domain, DNS, realm, principal, keytab, CA and one account required")
		return admailArgs{}, false
	}
	host, port, err := net.SplitHostPort(*dns)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if _, ipErr := netip.ParseAddr(host); err != nil || portErr != nil || number == 0 || ipErr != nil {
		_, _ = fmt.Fprintln(diagnostic, "DNS must be an explicit numeric IP:port")
		return admailArgs{}, false
	}
	if _, err := directory.UserBySAM(flags.Arg(0)); err != nil {
		_, _ = fmt.Fprintln(diagnostic, err)
		return admailArgs{}, false
	}
	return admailArgs{
		domain: *domain, dns: *dns, realm: *realm, principal: *principal,
		keytab: *keytab, ca: *ca, account: flags.Arg(0),
	}, true
}

func run(ctx context.Context, arguments []string, output, diagnostic io.Writer) int {
	args, ok := parseArgs(arguments, diagnostic)
	if !ok {
		return exitUsage
	}
	trust, err := adclient.NewTrust(adclient.TrustPolicy{CAFile: args.ca})
	if err != nil {
		_, _ = fmt.Fprintln(diagnostic, err)
		return exitTempFail
	}
	owner, err := adclient.NewKeytab(adclient.KeytabOptions{
		Discovery: adclient.DiscoveryOptions{Domain: args.domain, DNSServers: []string{args.dns}},
		Realm:     args.realm, Principal: args.principal, Keytab: args.keytab, Trust: trust,
	})
	if err != nil {
		_, _ = fmt.Fprintln(diagnostic, err)
		return exitUsage
	}
	work, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	value, err := lookup(work, owner, args.account)
	if err == nil {
		if _, writeErr := fmt.Fprintln(output, value); writeErr != nil {
			_, _ = fmt.Fprintln(diagnostic, writeErr)
			return exitTempFail
		}
		return 0
	}
	code, label := classify(err)
	_, _ = fmt.Fprintf(diagnostic, "%s: %v\n", label, err)
	return code
}

func classify(err error) (int, string) {
	code, label := 75, "directory or mailbox failure"
	var cleanup *cleanupError
	switch {
	case errors.As(err, &cleanup):
		label = "cleanup failure"
	case errors.Is(err, directory.ErrNotFound):
		code, label = 3, "recipient not found"
	case errors.Is(err, directory.ErrAmbiguous):
		code, label = 4, "recipient ambiguous"
	case errors.Is(err, directory.ErrMissingAttribute):
		code, label = 5, "mail attribute missing"
	case errors.Is(err, directory.ErrAmbiguousAttribute):
		code, label = 6, "mail attribute ambiguous"
	case errors.Is(err, errMailbox):
		code, label = 7, "mailbox rejected"
	}
	return code, label
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}
