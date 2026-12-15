package domain

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

func TestProxyReadFeedbackDistinguishesAttemptAndCallerDeadlines(t *testing.T) {
	ctx, cancel := context.WithTimeoutCause(context.Background(), 0, netutil.ErrReadAttemptTimeout)
	defer cancel()
	if !errors.Is(proxyReadFeedback(ctx, true, context.DeadlineExceeded), context.DeadlineExceeded) {
		t.Fatal("slow DC attempt was hidden from shared health")
	}
	caller, stop := context.WithTimeout(context.Background(), 0)
	defer stop()
	if !errors.Is(proxyReadFeedback(caller, true, context.DeadlineExceeded), context.Canceled) {
		t.Fatal("caller deadline poisoned DC health")
	}
	live, done := context.WithTimeout(context.Background(), time.Second)
	defer done()
	if !errors.Is(proxyReadFeedback(live, false, context.DeadlineExceeded), context.Canceled) {
		t.Fatal("retired generation poisoned DC health")
	}
}

func TestProxySessionsRequireExplicitBoundedMachinePool(t *testing.T) {
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	d.dcClients["dc.test"] = &ldapclient.ADClient{}
	if sessions, err := d.BorrowProxyReadSessions(); len(sessions) != 0 || !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) {
		t.Fatal("legacy pool was accepted", sessions, err)
	}
	d.cfg.LDAPProxyReads = true
	if sessions, err := d.BorrowProxyReadSessions(); len(sessions) != 0 || !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) {
		t.Fatal("unbound/uncapped connection was accepted", sessions, err)
	}
	if len(d.ldapBorrowers) != 0 {
		t.Fatal("rejected session retained a borrower")
	}
}
