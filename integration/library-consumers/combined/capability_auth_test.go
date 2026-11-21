package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/otuschhoff/adbind/ad/adclient"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

var (
	errCapabilityLocked = errors.New("synthetic application admission locked")
	errCapabilityTarget = errors.New("synthetic application refused the collection target")
)

type capabilityBroker struct {
	mu         sync.Mutex
	generation uint64
	validity   context.Context
	cancel     context.CancelCauseFunc
	locked     bool
	acquired   atomic.Int32
	granted    atomic.Int32
	released   atomic.Int32
	duplicate  atomic.Int32
	created    atomic.Int32
	deleted    atomic.Int32
	verified   atomic.Int32
	sealed     atomic.Int32
}

func newCapabilityBroker(t *testing.T) *capabilityBroker {
	t.Helper()
	broker := &capabilityBroker{generation: 1}
	broker.validity, broker.cancel = context.WithCancelCause(context.Background())
	t.Cleanup(func() {
		broker.mu.Lock()
		defer broker.mu.Unlock()
		broker.cancel(context.Canceled)
	})
	return broker
}

func (broker *capabilityBroker) lock() {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	broker.locked = true
	broker.cancel(errCapabilityLocked)
}

func (broker *capabilityBroker) recover() {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	broker.generation++
	broker.validity, broker.cancel = context.WithCancelCause(context.Background())
	broker.locked = false
}

//nolint:ireturn // Implements the public SDK broker contract in the consumer fixture.
func (broker *capabilityBroker) Acquire(ctx context.Context) (adclient.AuthenticationLease, error) {
	broker.acquired.Add(1)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if target, ok := adclient.TargetFromContext(ctx); ok {
		if target.Hostname != "dc-a.example.test" || target.Port != 1389 {
			return nil, errCapabilityTarget
		}
	}
	broker.mu.Lock()
	defer broker.mu.Unlock()
	if broker.locked {
		return nil, errCapabilityLocked
	}
	broker.granted.Add(1)
	return &capabilityGrant{broker: broker, validity: broker.validity, generation: broker.generation}, nil
}

type capabilityGrant struct {
	broker     *capabilityBroker
	validity   context.Context
	generation uint64
	released   atomic.Bool
}

func (grant *capabilityGrant) Identity() (adclient.AuthenticationIdentity, error) {
	return adclient.AuthenticationIdentity{Principal: "collector@EXAMPLE.TEST", Realm: "EXAMPLE.TEST", Generation: grant.generation}, nil
}

func (grant *capabilityGrant) Context() context.Context { return grant.validity }

func (grant *capabilityGrant) Release() {
	if !grant.released.CompareAndSwap(false, true) {
		grant.broker.duplicate.Add(1)
		return
	}
	grant.broker.released.Add(1)
}

//nolint:ireturn // Implements the public SDK lease contract in the consumer fixture.
func (grant *capabilityGrant) NewSecurityContext(ctx context.Context, service string, state *tls.ConnectionState) (adldap.SecurityContext, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if service != "ldap/dc-a.example.test@EXAMPLE.TEST" && service != "ldap/dc-b.example.test@EXAMPLE.TEST" {
		return nil, fmt.Errorf("unexpected synthetic service %s", service)
	}
	if state != nil {
		host := strings.TrimSuffix(strings.TrimPrefix(service, "ldap/"), "@EXAMPLE.TEST")
		if !state.HandshakeComplete || state.ServerName != host || len(state.VerifiedChains) == 0 {
			return nil, errors.New("broker did not receive verified logical TLS identity")
		}
		grant.broker.verified.Add(1)
	}
	grant.broker.created.Add(1)
	return &capabilityContext{broker: grant.broker, service: service}, nil
}

// This toy protocol qualifies public ownership/negotiation, not Kerberos crypto.
type capabilityContext struct {
	broker  *capabilityBroker
	service string
	step    int
	deleted atomic.Bool
}

func (value *capabilityContext) InitSecContext(service string, input []byte) ([]byte, bool, error) {
	return value.InitSecContextWithOptions(service, input, []int{2})
}

func (value *capabilityContext) InitSecContextWithOptions(service string, input []byte, options []int) ([]byte, bool, error) {
	if service != value.service || !slices.Contains(options, 2) {
		return nil, false, errors.New("exact service and mutual authentication required")
	}
	value.step++
	if value.step == 1 && len(input) == 0 {
		return []byte("init"), true, nil
	}
	if value.step == 2 && string(input) == "mutual" {
		return nil, false, nil
	}
	return nil, false, errors.New("unexpected synthetic context continuation")
}

func (*capabilityContext) NegotiateSaslAuth(input []byte, authz string) ([]byte, error) {
	if string(input) != "layers" || authz != "" {
		return nil, errors.New("unexpected synthetic SASL offer")
	}
	return []byte("selected"), nil
}

func (*capabilityContext) ConfirmBind() error { return nil }

func (value *capabilityContext) RequireConfidentiality() error {
	value.broker.sealed.Add(1)
	return nil
}

func (*capabilityContext) SealLimits() (int, int, error) { return 65536, 65536, nil }
func (*capabilityContext) Wrap(body []byte) ([]byte, error) {
	return append([]byte{0xa5}, body...), nil
}

func (*capabilityContext) Unwrap(body []byte) ([]byte, error) {
	if len(body) == 0 || body[0] != 0xa5 {
		return nil, errors.New("invalid synthetic sealed record")
	}
	return append([]byte(nil), body[1:]...), nil
}

func (value *capabilityContext) DeleteSecContext() error {
	if !value.deleted.CompareAndSwap(false, true) {
		return errors.New("synthetic security context deleted twice")
	}
	value.broker.deleted.Add(1)
	return nil
}
