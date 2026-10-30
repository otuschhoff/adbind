package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/ldapclient"
)

type dialer struct{ address string }

func (dialer dialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, dialer.address)
}

func run() (result error) {
	if len(os.Args) != 3 {
		return errors.New("explicit synthetic trust and LDAP peer required")
	}
	trust, err := ldapclient.NewTrust(ldapclient.TrustPolicy{CAFile: os.Args[1]})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	first, err := ldapclient.New(ldapclient.Options{Endpoint: "ldaps://dc.example.test:636", Trust: trust, Dialer: dialer{os.Args[2]}})
	if err != nil {
		return err
	}
	second, err := ldapclient.New(ldapclient.Options{Endpoint: "ldaps://dc.example.test:636", Trust: trust, Dialer: dialer{os.Args[2]}})
	if err != nil {
		return errors.Join(err, first.Close(ctx))
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		result = errors.Join(result, first.Close(cleanup), second.Close(cleanup))
	}()
	read := func(client *ldapclient.Client, name string) (string, error) {
		selector, err := directory.UserBySAM(name)
		if err != nil {
			return "", err
		}
		entry, err := directory.FindUnique(ctx, client, "DC=example,DC=test", selector, []string{"mail"})
		if err != nil {
			return "", err
		}
		return directory.SingleValue(entry, "mail")
	}
	if value, err := read(first, "alice"); err != nil || value != "alice@example.test" {
		return errors.Join(errors.New("unique non-POSIX mail read failed"), err)
	}
	for _, scenario := range []struct {
		name string
		want error
	}{
		{"missing", directory.ErrNotFound}, {"duplicate", directory.ErrAmbiguous},
		{"missingmail", directory.ErrMissingAttribute}, {"multimail", directory.ErrAmbiguousAttribute},
	} {
		if _, err := read(first, scenario.name); !errors.Is(err, scenario.want) {
			return errors.Join(fmt.Errorf("wrong outcome for %s", scenario.name), err)
		}
	}
	if _, err := read(first, "interrupted"); err == nil || errors.Is(err, directory.ErrNotFound) {
		return errors.New("outage became not-found")
	}
	if err := first.Close(ctx); err != nil {
		return err
	}
	if value, err := read(second, "alice"); err != nil || value != "alice@example.test" {
		return errors.Join(errors.New("closing first client affected second"), err)
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("independent protected LDAP consumer passed")
}
