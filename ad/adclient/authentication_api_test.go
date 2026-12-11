package adclient_test

import (
	"context"
	"crypto/tls"
	"errors"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/kerberos"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

var _ interface {
	Acquire(context.Context) (adclient.AuthenticationLease, error)
} = adclient.Authenticator(nil)

var _ interface {
	Identity() (adclient.AuthenticationIdentity, error)
	Context() context.Context
	NewSecurityContext(context.Context, string, *tls.ConnectionState) (adldap.SecurityContext, error)
	Release()
} = adclient.AuthenticationLease(nil)

func TestFrozenBrokerAuthenticationDeclarations(t *testing.T) {
	for _, contract := range []struct {
		value any
		names []string
	}{
		{adclient.Options{}, []string{"Locator", "Endpoint", "Resolver", "Credentials", "Authentication", "Principal", "Realm", "BaseDN", "Trust", "Protection", "DialContext", "Hooks", "ReadProfile", "EnableMutations", "ClientCertificate", "ExternalBind"}},
		{adclient.AuthenticationIdentity{}, []string{"Principal", "Realm", "Generation"}},
	} {
		actual := reflect.TypeOf(contract.value)
		if actual.NumField() != len(contract.names) {
			t.Fatal("broker API field inventory changed", actual)
		}
		for i, name := range contract.names {
			if actual.Field(i).Name != name {
				t.Fatal("broker API field order changed", actual, i, name)
			}
		}
	}
	if reflect.TypeFor[adclient.Authenticator]().NumMethod() != 1 || reflect.TypeFor[adclient.AuthenticationLease]().NumMethod() != 4 {
		t.Fatal("broker interface inventory changed")
	}
}

func TestBrokerConstructorValidationAndNoIO(t *testing.T) {
	b := newBroker(t)
	resolver := &brokerResolver{}
	locator, locatorErr := discovery.New(discovery.Options{Domain: "example.test", Resolver: resolver})
	if locatorErr != nil {
		t.Fatal(locatorErr)
	}
	defer func() {
		if err := locator.Close(t.Context()); err != nil {
			t.Error(err)
		}
	}()
	for _, edit := range []func(*adclient.Options){
		func(options *adclient.Options) { options.Credentials = new(kerberos.Credentials) },
		func(options *adclient.Options) { options.Authentication = nil },
		func(options *adclient.Options) { options.Locator = nil },
		func(options *adclient.Options) { options.Realm = "" },
		func(options *adclient.Options) {
			options.Realm, options.Principal = "", "alice@EXAMPLE.TEST"
		},
		func(options *adclient.Options) { options.Realm = "BAD REALM" },
		func(options *adclient.Options) { options.Principal = "alice@OTHER.TEST" },
		func(options *adclient.Options) { options.Principal = "alice@" },
		func(options *adclient.Options) { options.Principal = "/alice" },
		func(options *adclient.Options) {
			options.Authentication, options.Credentials, options.Principal = nil, new(kerberos.Credentials), "alice"
		},
	} {
		options := adclient.Options{Locator: locator, Authentication: b, Realm: "EXAMPLE.TEST", Protection: "gss_seal"}
		edit(&options)
		if owner, err := adclient.New(options); err == nil || owner != nil {
			t.Fatal("invalid broker configuration accepted")
		}
	}
	owner, err := adclient.New(adclient.Options{Locator: locator, Authentication: b, Realm: "example.test", Principal: "alice", Protection: "gss_seal"})
	if err != nil {
		t.Fatal(err)
	}
	if b.acquired.Load() != 0 || resolver.queries.Load() != 0 {
		t.Fatal("constructor performed authorization/discovery")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := owner.Search(canceled, brokerSearch()); !errors.Is(err, context.Canceled) || b.acquired.Load() != 0 {
		t.Fatal("already-canceled call entered broker", err)
	}
	if err := owner.Close(t.Context()); err != nil || b.validity.Err() != nil {
		t.Fatal("constructor cleanup closed broker", err)
	}
}
