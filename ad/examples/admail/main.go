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
	"net/mail"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/client"
	"github.com/otuschhoff/adbind/ad/directory"
)

type recipientClient interface {
	FindUnique(context.Context, directory.Selector, []string) (*client.Entry, error)
	Close(context.Context) error
}

var errMailbox = errors.New("mail attribute is not a single supported bare mailbox")

type cleanupError struct{ cause error }

func (err *cleanupError) Error() string { return "recipient cleanup failed: " + err.cause.Error() }
func (err *cleanupError) Unwrap() error { return err.cause }

func bareMailbox(value string) error {
	if value == "" || len(value) > 254 || strings.ContainsAny(value, "\r\n\x00") || strings.Count(value, "@") != 1 {
		return errMailbox
	}
	for _, character := range value {
		if character < '!' || character > '~' {
			return fmt.Errorf("%w: printable ASCII without whitespace required", errMailbox)
		}
	}
	address, err := mail.ParseAddress(value)
	if err != nil || address.Name != "" || address.Address != value {
		return errMailbox
	}
	return nil
}

func lookup(ctx context.Context, owner recipientClient, selector directory.Selector) (value string, resultErr error) {
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := owner.Close(cleanup); err != nil {
			value = ""
			resultErr = &cleanupError{errors.Join(resultErr, err)}
		}
	}()
	entry, err := owner.FindUnique(ctx, selector, []string{"mail"})
	if err != nil {
		return "", err
	}
	value, err = directory.SingleValue(entry, "mail")
	if err != nil {
		return "", err
	}
	if err := bareMailbox(value); err != nil {
		return "", err
	}
	return value, nil
}

func run(ctx context.Context, arguments []string, output, diagnostic io.Writer) int {
	flags := flag.NewFlagSet("admail", flag.ContinueOnError)
	flags.SetOutput(diagnostic)
	domain := flags.String("domain", "", "explicit AD DNS domain")
	dns := flags.String("dns", "", "explicit numeric DNS server IP:port")
	realm := flags.String("realm", "", "explicit Kerberos realm")
	principal := flags.String("principal", "", "provisioned keytab principal")
	keytab := flags.String("keytab", "", "absolute existing keytab path (read only)")
	ca := flags.String("ca", "", "explicit trusted LDAP CA PEM file")
	if err := flags.Parse(arguments); err != nil {
		return 64
	}
	if flags.NArg() != 1 || *domain == "" || *dns == "" || *realm == "" || *principal == "" || *keytab == "" || *ca == "" {
		_, _ = fmt.Fprintln(diagnostic, "explicit domain, DNS, realm, principal, keytab, CA and one account required")
		return 64
	}
	host, port, err := net.SplitHostPort(*dns)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if _, ipErr := netip.ParseAddr(host); err != nil || portErr != nil || number == 0 || ipErr != nil {
		_, _ = fmt.Fprintln(diagnostic, "DNS must be an explicit numeric IP:port")
		return 64
	}
	selector, err := directory.UserBySAM(flags.Arg(0))
	if err != nil {
		_, _ = fmt.Fprintln(diagnostic, err)
		return 64
	}
	trust, err := client.NewTrust(client.TrustPolicy{CAFile: *ca})
	if err != nil {
		_, _ = fmt.Fprintln(diagnostic, err)
		return 75
	}
	owner, err := client.NewKeytab(client.KeytabOptions{Discovery: client.DiscoveryOptions{Domain: *domain, DNSServers: []string{*dns}},
		Realm: *realm, Principal: *principal, Keytab: *keytab, Trust: trust})
	if err != nil {
		_, _ = fmt.Fprintln(diagnostic, err)
		return 64
	}
	work, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	value, err := lookup(work, owner, selector)
	if err == nil {
		if _, err := fmt.Fprintln(output, value); err != nil {
			_, _ = fmt.Fprintln(diagnostic, err)
			return 75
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
