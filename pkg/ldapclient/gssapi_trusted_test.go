package ldapclient

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/ldap/v3"
)

func TestGSSAPICandidateFailures(t *testing.T) {
	const duplicate = "ldap/first\tname@EXAMPLE.TEST"
	const next = "ldap/next@EXAMPLE.TEST"
	missing := &messages.KRBError{ErrorCode: errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN}
	denied := ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("bind denied"))
	// Even an LDAP bind error containing the legacy fallback token is terminal.
	bindDenied := fmt.Errorf("KDC_ERR_S_PRINCIPAL_UNKNOWN: %w", denied)
	type outcome struct {
		stage gssapiAttemptStage
		err   error
	}
	tests := []struct {
		name       string
		candidates []string
		outcomes   []outcome
		kind       dcrouter.FailureKind
	}{
		{
			name: "empty", kind: dcrouter.FailureOther,
		},
		{
			name: "exhausted duplicates", candidates: []string{duplicate, duplicate},
			outcomes: []outcome{
				{stage: gssapiTicketStage, err: missing}, {stage: gssapiClientStage, err: missing},
			},
			kind: dcrouter.FailureNotFound,
		},
		{
			name: "terminal bind", candidates: []string{duplicate, next, "unused"},
			outcomes: []outcome{
				{stage: gssapiTicketStage, err: missing}, {stage: gssapiBindStage, err: bindDenied},
			},
			kind: dcrouter.FailureAuthorization,
		},
		{
			name: "terminal timeout", candidates: []string{duplicate, next, "unused"},
			outcomes: []outcome{
				{stage: gssapiClientStage, err: missing}, {stage: gssapiTicketStage, err: context.DeadlineExceeded},
			},
			kind: dcrouter.FailureTimeout,
		},
		{
			name: "single failure", candidates: []string{next},
			outcomes: []outcome{{stage: gssapiBindStage, err: denied}},
			kind:     dcrouter.FailureAuthorization,
		},
		{
			name:       "token in candidate does not permit fallback",
			candidates: []string{"ldap/KDC_ERR_S_PRINCIPAL_UNKNOWN@EXAMPLE.TEST", "unused"},
			outcomes:   []outcome{{stage: gssapiTicketStage, err: context.Canceled}},
			kind:       dcrouter.FailureCanceled,
		},
		{
			name: "later success", candidates: []string{duplicate, next, "unused"},
			outcomes: []outcome{
				{stage: gssapiTicketStage, err: missing}, {stage: gssapiBindStage},
			},
			kind: dcrouter.FailureNone,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := make([]string, 0, len(tt.candidates))
			err := runGSSAPICandidates(nil, tt.candidates, "bound", func(spn string) gssapiAttemptResult {
				if len(calls) >= len(tt.outcomes) {
					t.Fatalf("unexpected attempt for %q", spn)
				}
				outcome := tt.outcomes[len(calls)]
				calls = append(calls, spn)
				if outcome.err == nil {
					return gssapiAttemptResult{}
				}
				return gssapiAttemptFailure(spn, outcome.stage, outcome.err)
			})
			if !slices.Equal(calls, tt.candidates[:len(tt.outcomes)]) {
				t.Fatalf("attempts = %q, want %q", calls, tt.candidates[:len(tt.outcomes)])
			}
			if got := dcrouter.ClassifyError(err); got != tt.kind {
				t.Fatalf("classification = %s, want %s: %v", got, tt.kind, err)
			}
			if got := dcrouter.Retryable(err); got != (tt.kind == dcrouter.FailureTimeout) {
				t.Fatalf("unexpected router retry decision %t: %v", got, err)
			}
			if tt.kind == dcrouter.FailureNone {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected a bind failure")
			}
			lines := make([]string, 0, len(tt.outcomes))
			for i, outcome := range tt.outcomes {
				if !errors.Is(err, outcome.err) {
					t.Errorf("failure %d lost its original cause %v: %v", i, outcome.err, err)
				}
				lines = append(lines, fmt.Sprintf("%s for %q: %v", outcome.stage, calls[i], outcome.err))
			}
			want := "GSSAPI bind failed: " + strings.Join(lines, "\n")
			if len(lines) == 0 {
				want += "unknown error"
			}
			if err.Error() != want {
				t.Errorf("failure text = %q, want %q", err.Error(), want)
			}
		})
	}
}
