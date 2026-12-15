package ldaputil

import (
	"context"
	"errors"
	"testing"

	sdkldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/ldap/v3"
)

type responseSource func(context.Context) ldap.Response

func (s responseSource) SearchAsync(ctx context.Context, _ *ldap.SearchRequest, _ int) ldap.Response { //nolint:ireturn // Implements AsyncSearcher.
	return s(ctx)
}

type responseItem struct {
	entry    *ldap.Entry
	referral string
}

type queuedResponse struct {
	items   <-chan responseItem
	current responseItem
}

func (r *queuedResponse) Next() bool {
	item, ok := <-r.items
	r.current = item
	return ok
}

func (r *queuedResponse) Entry() *ldap.Entry     { return r.current.entry }
func (r *queuedResponse) Referral() string       { return r.current.referral }
func (*queuedResponse) Controls() []ldap.Control { return nil }
func (*queuedResponse) Err() error               { return nil }

func TestSearchBoundedRejectsPartialResultsAndDrains(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		last     responseItem
		maxBytes int
		wantCode uint16
		wantErr  error
	}{
		{
			name: "byte budget", maxBytes: 64, wantCode: ldap.LDAPResultAdminLimitExceeded,
			last: responseItem{entry: &ldap.Entry{DN: "cn=over-budget"}},
		},
		{
			name: "referral", maxBytes: 1024, wantCode: ldap.LDAPResultUnwillingToPerform,
			last: responseItem{referral: "ldap://other.example.test"}, wantErr: sdkldap.ErrReferralRejected,
		},
		{
			name: "nil attribute", maxBytes: 1024,
			last:    responseItem{entry: &ldap.Entry{Attributes: []*ldap.EntryAttribute{nil}}},
			wantErr: sdkldap.ErrMalformed,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			drained := make(chan struct{})
			source := responseSource(func(searchCtx context.Context) ldap.Response {
				items := make(chan responseItem, 2)
				items <- responseItem{entry: &ldap.Entry{DN: "cn=first"}}
				items <- tc.last
				go func() {
					<-searchCtx.Done()
					close(drained)
					close(items)
				}()
				return &queuedResponse{items: items}
			})
			result, err := SearchBounded(ctx, source, &ldap.SearchRequest{}, tc.maxBytes)
			if result != nil || err == nil {
				t.Fatalf("returned partial result or no error: %v, %v", result, err)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("error %v does not wrap %v", err, tc.wantErr)
			}
			if tc.wantCode != 0 && !ldap.IsErrorWithCode(err, tc.wantCode) {
				t.Errorf("error %v does not retain LDAP code %d", err, tc.wantCode)
			}
			select {
			case <-drained:
			default:
				t.Error("returned before cancellation reached the response producer")
			}
		})
	}
}
