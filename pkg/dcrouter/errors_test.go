package dcrouter

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/ldap/v3"
)

func TestClassifyWrappedFailures(t *testing.T) {
	for _, test := range []struct {
		err   error
		kind  FailureKind
		retry bool
	}{
		{syscall.ECONNRESET, FailureTransport, true},
		{context.DeadlineExceeded, FailureTimeout, true},
		{context.Canceled, FailureCanceled, false},
		{ldap.NewError(ldap.ErrorNetwork, &ldaptransport.ProtectionError{Host: "dc.example.test", Err: errors.New("certificate rejected")}), FailureProtection, false},
		{ldap.NewError(ldap.LDAPResultBusy, nil), FailureUnavailable, true},
		{ldap.NewError(ldap.LDAPResultNoSuchObject, nil), FailureNotFound, false},
		{ldap.NewError(ldap.LDAPResultInvalidCredentials, nil), FailureCredentials, false},
		{ldap.NewError(ldap.LDAPResultInsufficientAccessRights, nil), FailureAuthorization, false},
	} {
		err := fmt.Errorf("operation: %w", test.err)
		if got := ClassifyError(err); got != test.kind {
			t.Errorf("%v: kind %s, want %s", err, got, test.kind)
		}
		if got := Retryable(err); got != test.retry {
			t.Errorf("%v: retry %v, want %v", err, got, test.retry)
		}
	}
}

func TestKerberosAndAggregateFailureClassification(t *testing.T) {
	credentials := messages.KRBError{ErrorCode: 24}
	unavailable := messages.KRBError{ErrorCode: 29}
	for _, err := range []error{credentials, &credentials} {
		if ClassifyError(fmt.Errorf("wrapped: %w", err)) != FailureCredentials {
			t.Fatal("KRB credential type lost")
		}
	}
	if ClassifyError(errors.Join(credentials, unavailable)) != FailureUnavailable {
		t.Fatal("transient aggregate lost")
	}
	if Retryable(errors.New("connection reset by peer")) {
		t.Fatal("text was mistaken for a typed transport failure")
	}
}

func TestLDAPWrapperPreservesTypedTransportTimeout(t *testing.T) {
	err := ldap.NewError(ldap.ErrorNetwork, &net.DNSError{Err: "timeout", IsTimeout: true})
	if got := ClassifyError(fmt.Errorf("search: %w", err)); got != FailureTimeout {
		t.Fatalf("wrapped timeout classified as %s", got)
	}
}

type nestedJoinError struct {
	children []error
}

func (e nestedJoinError) Error() string   { return "joined" }
func (e nestedJoinError) Unwrap() []error { return e.children }

func TestClassifyErrorTypedNilAndDeepJoinSafety(t *testing.T) {
	var nilLDAP *ldap.Error
	var nilKRB *messages.KRBError
	var nilDNS *net.DNSError
	var nilOp *net.OpError

	for name, err := range map[string]error{
		"nil-ldap": nilLDAP,
		"nil-krb":  nilKRB,
		"nil-dns":  nilDNS,
		"nil-op":   nilOp,
	} {
		if got := ClassifyError(err); got != FailureOther {
			t.Fatalf("ClassifyError(%s) = %s, want FailureOther", name, got)
		}
	}

	// Build a deeply nested Unwrap() []error chain exceeding maxClassifyDepth.
	deep := errors.New("leaf")
	for range maxClassifyDepth + 10 {
		deep = nestedJoinError{children: []error{deep}}
	}
	if got := ClassifyError(deep); got != FailureOther {
		t.Fatalf("ClassifyError(deep) = %s, want FailureOther", got)
	}
}
