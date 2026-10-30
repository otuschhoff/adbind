// Package discovery adapts a borrowed locator to Kerberos KDC routing.
package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	locate "github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v8/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v8/messages"
)

type Provider struct {
	locator *locate.Locator
	realm   string
	hooks   observe.Hooks
}

// New borrows the locator; neither this adapter nor a credential owner closes it.
// The explicit realm is the only supported scope, including referral requests.
func New(locator *locate.Locator, realm string, hooks observe.Hooks) (*Provider, error) {
	if locator == nil || realm == "" || strings.TrimSpace(realm) != realm {
		return nil, fmt.Errorf("locator and explicit Kerberos realm required")
	}
	return &Provider{locator: locator, realm: strings.ToUpper(realm), hooks: hooks}, nil
}

func (provider *Provider) KDCs(ctx context.Context, realm string) ([]string, error) {
	if !strings.EqualFold(realm, provider.realm) {
		return nil, fmt.Errorf("locator adapter does not route this Kerberos realm")
	}
	result, err := provider.locator.Locate(ctx, locate.Request{Role: locate.RoleKerberos})
	if err != nil {
		return nil, err
	}
	addresses := make([]string, len(result.Candidates))
	for index, candidate := range result.Candidates {
		addresses[index] = candidate.Address()
	}
	return addresses, nil
}

func (provider *Provider) BeginAttempt(realm, address string) (func(error), bool) {
	if !strings.EqualFold(realm, provider.realm) {
		return nil, false
	}
	result, err := provider.locator.Snapshot(locate.RoleKerberos)
	if err != nil {
		provider.hooks.Completed(context.Background(), "discovery_health", time.Now(), err)
		return nil, false
	}
	for _, candidate := range result.Candidates {
		if candidate.Address() != address {
			continue
		}
		token, err := provider.locator.BeginAttempt(candidate)
		if err != nil {
			provider.hooks.Completed(context.Background(), "discovery_health", time.Now(), err)
			return nil, false
		}
		started := time.Now()
		return func(outcome error) {
			var protocol messages.KRBError
			if errors.As(outcome, &protocol) && protocol.ErrorCode == errorcode.KDC_ERR_SVC_UNAVAILABLE {
				outcome = errors.Join(outcome, &net.DNSError{Err: "KDC service unavailable", IsTemporary: true})
			}
			err := provider.locator.FinishAttempt(token, outcome)
			provider.hooks.Completed(context.Background(), "discovery_health", started, err)
		}, true
	}
	return nil, false
}
