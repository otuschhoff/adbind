package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/client"
	"github.com/otuschhoff/adbind/ad/directory"
)

func run() (result error) {
	if len(os.Args) != 4 {
		return errors.New("explicit keytab, CA and private DNS required")
	}
	trust, err := client.NewTrust(client.TrustPolicy{CAFile: os.Args[2]})
	if err != nil {
		return err
	}
	options := client.KeytabOptions{Discovery: client.DiscoveryOptions{Domain: "example.test", DNSServers: []string{os.Args[3]}},
		Realm: "EXAMPLE.TEST", Principal: "MACHINE$@EXAMPLE.TEST", Keytab: os.Args[1], Trust: trust}
	first, err := client.NewKeytab(options)
	if err != nil {
		return err
	}
	second, err := client.NewKeytab(options)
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
	read := func(owner *client.Client, account string) (string, error) {
		selector, err := directory.UserBySAM(account)
		if err != nil {
			return "", err
		}
		entry, err := owner.FindUnique(ctx, selector, []string{"mail"})
		if err != nil {
			return "", err
		}
		return directory.SingleValue(entry, "mail")
	}
	var workers sync.WaitGroup
	failures := make(chan error, 2)
	for _, owner := range []*client.Client{first, second} {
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
	for _, scenario := range []struct {
		account string
		want    error
	}{
		{"missing", directory.ErrNotFound}, {"duplicate", directory.ErrAmbiguous}, {"missingmail", directory.ErrMissingAttribute}, {"multimail", directory.ErrAmbiguousAttribute},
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
	faulty, err := client.NewKeytab(options)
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
