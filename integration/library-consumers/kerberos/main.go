package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/kerberos"
)

func run() (result error) {
	if len(os.Args) != 5 {
		return errors.New("two provisioned keytabs and private KDC addresses required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	owners := make([]*kerberos.Credentials, 0, 2)
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		for _, owner := range owners {
			result = errors.Join(result, owner.Close(cleanup))
		}
	}()
	for index, realm := range []string{"EXAMPLE.TEST", "OTHER.TEST"} {
		address := os.Args[index+3]
		owner, err := kerberos.New(kerberos.Options{
			Keytab: os.Args[index+1], Principal: "mailer@" + realm,
			KDCProvider: kerberos.KDCProviderFunc(func(context.Context, string) ([]string, error) {
				return []string{address}, nil
			}),
		})
		if err != nil {
			return err
		}
		owners = append(owners, owner)
	}
	leases := make([]*kerberos.Lease, len(owners))
	defer func() {
		for _, lease := range leases {
			lease.Release()
		}
	}()
	failures := make([]error, len(owners))
	var workers sync.WaitGroup
	for index, owner := range owners {
		workers.Go(func() { leases[index], failures[index] = owner.Acquire(ctx) })
	}
	workers.Wait()
	if err := errors.Join(failures...); err != nil {
		return err
	}
	first, err := leases[0].ServiceTicket(ctx, "host/dc.example.test@EXAMPLE.TEST")
	if err != nil || first.Realm != "EXAMPLE.TEST" || !time.Now().Before(first.Expires) {
		return errors.Join(errors.New("first scoped service operation failed"), err)
	}
	security, err := leases[0].NewSecurityContext(ctx, "host/dc.example.test@EXAMPLE.TEST")
	if err != nil {
		return err
	}
	if _, more, err := security.InitSecContext("host/dc.example.test@EXAMPLE.TEST", nil); err != nil || !more {
		return errors.Join(err, security.DeleteSecContext(), errors.New("scoped GSSAPI AP-REQ failed"))
	}
	if err := security.DeleteSecContext(); err != nil {
		return err
	}
	leases[0].Release()
	if err := owners[0].Close(ctx); err != nil {
		return err
	}
	second, err := leases[1].ServiceTicket(ctx, "host/dc.other.test@OTHER.TEST")
	if err != nil || second.Realm != "OTHER.TEST" || !time.Now().Before(second.Expires) {
		return errors.Join(errors.New("closing first owner changed second"), err)
	}
	leases[1].Release()
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("independent Kerberos consumer passed")
}
