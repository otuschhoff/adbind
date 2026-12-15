package ldapproxy

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/otuschhoff/ldap/v3"
)

func TestDisabledReadTimerPreservesRetryFailover(t *testing.T) {
	for _, failure := range []bool{false, true} {
		first := &fixtureSession{dc: "dc1", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
			if failure {
				return nil, ldap.NewError(ldap.LDAPResultUnavailable, errors.New("retry"))
			}
			time.Sleep(150 * time.Millisecond)
			return &ldap.SearchResult{}, nil
		}}
		second := &fixtureSession{dc: "dc2", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
			return &ldap.SearchResult{}, nil
		}}
		b := backendFixture(first, second)
		b.disableHedge = true
		read, err := b.read(context.Background(), backendQuery(), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		read.close()
		expected := int32(0)
		if failure {
			expected = 1
		}
		if second.calls.Load() != expected || b.Snapshot().HedgeIneligible != 1 {
			t.Fatal("disabled timer changed failover or silently hedged", second.calls.Load(), b.Snapshot())
		}
	}
}
