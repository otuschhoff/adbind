package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/discovery"
)

type resolver struct{ domain string }

func (resolver resolver) LookupSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if !strings.HasSuffix(name, "."+resolver.domain) {
		return "", nil, errors.New("cross-instance domain lookup")
	}
	return "", []*net.SRV{{Target: "dc." + resolver.domain + ".", Port: 1389, Priority: 3, Weight: 7}}, nil
}

func (resolver resolver) LookupHost(ctx context.Context, name string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if name != "dc."+resolver.domain {
		return nil, errors.New("cross-instance host lookup")
	}
	return []string{"192.0.2.10", "2001:db8::10"}, nil
}

func run() (err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	first, err := discovery.New(discovery.Options{Domain: "first.test", Resolver: resolver{"first.test"}})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closeOwner(first)) }()
	second, err := discovery.New(discovery.Options{Domain: "second.test", Resolver: resolver{"second.test"}})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closeOwner(second)) }()
	for _, owner := range []*discovery.Locator{first, second} {
		result, err := owner.Locate(ctx, discovery.Request{})
		if err != nil {
			return err
		}
		if len(result.Candidates) != 1 || result.Candidates[0].FQDN != "dc."+result.Domain ||
			result.Candidates[0].Port != 1389 || len(result.Candidates[0].Addresses) != 2 ||
			result.Candidates[0].Priority != 3 || result.Candidates[0].Weight != 7 {
			return errors.New("consumer lost concrete identity/SRV/address metadata")
		}
		token, err := owner.BeginAttempt(result.Candidates[0])
		if err != nil {
			return err
		}
		if err := owner.FinishAttempt(token, nil); err != nil {
			return err
		}
	}
	if err := first.Close(ctx); err != nil {
		return err
	}
	if _, err := first.Locate(ctx, discovery.Request{}); !errors.Is(err, discovery.ErrClosed) {
		return fmt.Errorf("closed owner admitted work: %v", err)
	}
	if _, err := second.Locate(ctx, discovery.Request{Role: discovery.RoleKerberos}); err != nil {
		return fmt.Errorf("closing another owner broke discovery: %w", err)
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if _, err := fmt.Fprintln(os.Stdout, "independent discovery consumer passed"); err != nil {
		os.Exit(1)
	}
}

func closeOwner(owner *discovery.Locator) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return owner.Close(ctx)
}
