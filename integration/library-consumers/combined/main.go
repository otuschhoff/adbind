// The combined consumer checks how the public DNS, Kerberos, and LDAP APIs work together.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/kerberos"
)

func run() (result error) {
	qualify := len(os.Args) == 5 && os.Args[4] == "--qualify"
	if len(os.Args) != 4 && !qualify {
		return errors.New("explicit keytab, CA and private DNS required")
	}
	trust, err := adclient.NewTrust(adclient.TrustPolicy{CAFile: os.Args[2]})
	if err != nil {
		return err
	}
	bootstrap, err := netip.ParseAddrPort(os.Args[3])
	if err != nil {
		return err
	}
	options := adclient.ADOptions{
		DNS: addns.Options{
			Domain: "example.test", Bootstrap: []netip.AddrPort{bootstrap}, RecursionProbeZone: "external.test", MinSpacing: time.Millisecond,
			DNS: dns.Options{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != bootstrap.String() && address != "127.0.0.1:53" {
					return nil, fmt.Errorf("unexpected private DNS endpoint %s", address)
				}
				return (&net.Dialer{}).DialContext(ctx, network, bootstrap.String())
			}},
		},
		Credentials: kerberos.Options{Realm: "EXAMPLE.TEST", Principal: "MACHINE$@EXAMPLE.TEST", Keytab: os.Args[1]}, Trust: trust,
	}
	first, err := adclient.NewAD(options)
	if err != nil {
		return err
	}
	second, err := adclient.NewAD(options)
	if err != nil {
		return errors.Join(err, first.Close(context.Background()))
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		result = errors.Join(result, first.Close(ctx), second.Close(ctx))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	read := func(owner *adclient.Client, account string) (string, error) {
		user, err := owner.Users().FindBySAM(ctx, account)
		if err != nil {
			return "", err
		}
		return user.CanonicalMail()
	}
	var workers sync.WaitGroup
	failures := make(chan error, 2)
	for _, owner := range []*adclient.Client{first, second} {
		workers.Go(func() {
			value, err := read(owner, "alice")
			if err != nil || value != "alice@example.test" {
				failures <- errors.Join(errors.New("independent recipient lookup failed"), err)
			}
		})
	}
	workers.Wait()
	close(failures)
	for err := range failures {
		result = errors.Join(result, err)
	}
	if result != nil {
		return result
	}
	sharedDNS, err := first.DNS()
	if err != nil {
		return err
	}
	hosts, err := sharedDNS.LookupHost(ctx, "dc.example.test")
	if err != nil || len(hosts.Addresses) != 1 || hosts.Addresses[0].String() != "127.0.0.1" {
		return errors.Join(errors.New("shared AD DNS lookup failed"), err)
	}
	lease, err := first.Credentials().Acquire(ctx)
	if err != nil {
		return err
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
	if value, err := read(first, "primary"); err != nil || value != "Primary@example.test" {
		return errors.Join(errors.New("primary SMTP precedence failed"), err)
	}
	if qualify {
		if os.Geteuid() <= 0 {
			return errors.New("qualification requires an explicitly non-root process")
		}
		old, err := first.Credentials().Acquire(ctx)
		if err != nil {
			return err
		}
		defer old.Release()
		fmt.Printf("combined qualification ready uid=%d\n", os.Geteuid())
		reply, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil || strings.TrimSpace(reply) != "continue" {
			return errors.Join(errors.New("external fixture handoff failed"), err)
		}
		refreshed, err := first.Refresh(ctx)
		if err != nil || len(refreshed.LDAP.Candidates) != 1 || refreshed.LDAP.Candidates[0].FQDN != "dc2.example.test" ||
			len(refreshed.Kerberos.Candidates) != 1 || refreshed.Kerberos.Candidates[0].FQDN != "dc2.example.test" {
			return errors.Join(errors.New("combined endpoint refresh failed"), err)
		}
		current, err := first.Credentials().Acquire(ctx)
		if err != nil {
			return err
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
		if _, err := old.ServiceTicket(ctx, "ldap/dc.example.test"); !errors.Is(err, kerberos.ErrCredentialsChanged) {
			return errors.Join(errors.New("old credential generation was not retired"), err)
		}
		old.Release()
		if value, err := read(first, "alice"); err != nil || value != "alice@example.test" {
			return errors.Join(errors.New("replacement LDAP endpoint failed"), err)
		}
	}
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
		if _, err := read(first, scenario.account); !errors.Is(err, scenario.want) {
			return errors.Join(fmt.Errorf("wrong outcome for %s", scenario.account), err)
		}
	}
	if _, err := read(first, "outage"); err == nil || errors.Is(err, directory.ErrNotFound) {
		return errors.New("partial outage became a recipient or not-found")
	}
	if err := first.Close(ctx); err != nil {
		return err
	}
	if _, err := sharedDNS.LookupHost(ctx, "dc.example.test"); !errors.Is(err, addns.ErrClosed) {
		return errors.Join(errors.New("owned DNS remained open"), err)
	}
	if _, err := first.Credentials().Acquire(ctx); !errors.Is(err, kerberos.ErrClosed) {
		return errors.Join(errors.New("owned credentials remained open"), err)
	}
	if value, err := read(second, "alice"); err != nil || value != "alice@example.test" {
		return errors.Join(errors.New("closing first owner affected second"), err)
	}
	cause := errors.New("synthetic downstream connection cleanup failure")
	options.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		connection, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return failingClose{connection, cause}, nil
	}
	faulty, err := adclient.NewAD(options)
	if err != nil {
		return err
	}
	if _, err := read(faulty, "alice"); err != nil {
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
	fmt.Println("independent combined AD consumer passed")
}
