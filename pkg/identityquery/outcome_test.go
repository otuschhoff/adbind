package identityquery

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

func TestTypedOutcomesPreserveCausesAndCancellationPriority(t *testing.T) {
	cause := errors.New("opaque provider failure")
	for _, code := range []Code{NotFound, Unsupported, InvalidRequest, InvalidMapping, Ambiguous, Unavailable, Busy, TooLarge, Cancelled, Deadline, Denied, EnumerationEnd} {
		err := fmt.Errorf("operation: %w", &Error{Code: code, Cause: cause})
		if CodeOf(err) != code || !errors.Is(err, cause) {
			t.Fatalf("outcome/cause lost: %s %v", code, err)
		}
	}
	for _, test := range []struct {
		err  error
		want Code
	}{
		{nil, Found},
		{fmt.Errorf("wrapped: %w", ldap.NewError(ldap.LDAPResultNoSuchObject, cause)), NotFound},
		{ldap.NewError(ldap.LDAPResultAdminLimitExceeded, cause), TooLarge},
		{ldap.NewError(ldap.LDAPResultInsufficientAccessRights, cause), Denied},
		{fmt.Errorf("wrapped: %w", fs.ErrPermission), Denied},
		{&Error{Code: NotFound, Cause: context.Canceled}, Cancelled},
		{&Error{Code: NotFound, Cause: context.DeadlineExceeded}, Deadline},
		{errors.Join(ldapattr.ErrIdentityChanged, ldapattr.ErrInvalidMapping), Busy},
		{errors.New("not found, no such object, LDAP error 32"), Unavailable},
	} {
		if got := CodeOf(test.err); got != test.want {
			t.Fatalf("classification: %v got=%s want=%s", test.err, got, test.want)
		}
	}
}

func TestCancelledScopeOpeningCannotBecomeUnavailable(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s, err := New([]Scope{{DNSName: "a.test", Open: func(context.Context) (Backend, func() error) { cancel(); return nil, nil }}})
	if err != nil {
		t.Fatal(err)
	}
	if value, err := s.UserByName(ctx, "alice"); value != nil || CodeOf(err) != Cancelled {
		t.Fatalf("opening lost cancellation: %+v %v", value, err)
	}
}
