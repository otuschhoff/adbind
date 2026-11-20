package addns

import (
	"context"
	"errors"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/addns/internal/topology"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/dnswire"
	"github.com/otuschhoff/adbind/ad/observe"
)

// Only rejected admission/preparation is reported here. Admitted questions
// report at the DNS leaf, so forwarding never emits a second completion.
func (client *Client) startLookup(ctx context.Context, name string, kind dnsmessage.Type, stage string) (current *operation, work context.Context, owner *dns.Client, plan topology.Plan, err error) {
	started := time.Now()
	defer func() {
		if err == nil {
			return
		}
		if current != nil {
			client.finish(current)
		}
		if hook := client.options.DNS.Summary; hook != nil {
			outcome := dns.SummaryFailed
			switch {
			case errors.Is(err, context.Canceled):
				outcome = dns.SummaryCanceled
			case errors.Is(err, context.DeadlineExceeded):
				outcome = dns.SummaryDeadline
			}
			purpose := dns.PurposeApplication
			if label := dnswire.Purpose(ctx); label != "" {
				purpose = dns.SummaryPurpose(label)
			}
			hook(dns.SummaryEvent{
				Scope: observe.ScopeFromContext(ctx), LookupID: dnswire.ObservationID(), QuestionID: dnswire.ObservationID(),
				Operation: stage, Purpose: purpose, Name: name, Type: kind, Duration: time.Since(started), Outcome: outcome,
			})
		}
	}()
	query, err := dnswire.Question(name, kind)
	if err != nil {
		return nil, nil, nil, plan, err
	}
	name = query.Name.String()
	if err = client.queryPolicy().CheckQuestion(query); err != nil {
		return nil, nil, nil, plan, err
	}
	current, err = client.begin(ctx, false)
	if err != nil {
		return nil, nil, nil, plan, err
	}
	work, owner, plan, err = client.prepare(current)
	if err != nil {
		err = client.publication(current, err)
	}
	return current, work, owner, plan, err
}

func (client *Client) queryPolicy() dnswire.QueryPolicy {
	return dnswire.QueryPolicy{
		Domain:        client.options.Domain,
		NamespaceOnly: client.options.QualificationPolicy == QualificationNamespaceOnly,
		Optimistic:    client.options.QualificationPolicy == QualificationOptimistic,
	}
}
