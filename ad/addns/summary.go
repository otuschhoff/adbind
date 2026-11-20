package addns

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/addns/internal/topology"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/dnswire"
	"github.com/otuschhoff/adbind/ad/observe"
)

// Only rejected admission/preparation is reported here. Admitted questions
// report at the DNS leaf, so forwarding never emits a second completion.
func (client *Client) startLookup(
	ctx context.Context,
	name string,
	kind dnsmessage.Type,
	stage string,
) (*operation, context.Context, *dns.Client, topology.Plan, error) {
	started := time.Now()
	var current *operation
	var err error
	defer func() {
		if err == nil {
			return
		}
		if current != nil {
			client.finish(current)
		}
		client.summarizeLookupRejection(ctx, dns.SummaryEvent{Operation: stage, Name: name, Type: kind}, started, err)
	}()
	name, err = client.checkLookupQuestion(name, kind)
	if err != nil {
		return nil, nil, nil, topology.Plan{}, err
	}
	current, err = client.begin(ctx, false)
	if err != nil {
		return nil, nil, nil, topology.Plan{}, err
	}
	work, owner, plan, err := client.prepare(current)
	if err != nil {
		err = client.publication(current, err)
	}
	return current, work, owner, plan, err
}

func (client *Client) checkLookupQuestion(name string, kind dnsmessage.Type) (string, error) {
	query, err := dnswire.Question(name, kind)
	if err != nil {
		return name, fmt.Errorf("build lookup question: %w", err)
	}
	name = query.Name.String()
	if err = client.queryPolicy().CheckQuestion(query); err != nil {
		return name, fmt.Errorf("check lookup question policy: %w", err)
	}
	return name, nil
}

func (client *Client) summarizeLookupRejection(ctx context.Context, event dns.SummaryEvent, started time.Time, err error) {
	hook := client.options.DNS.Summary
	if hook == nil {
		return
	}
	event.Outcome = dns.SummaryFailed
	switch {
	case errors.Is(err, context.Canceled):
		event.Outcome = dns.SummaryCanceled
	case errors.Is(err, context.DeadlineExceeded):
		event.Outcome = dns.SummaryDeadline
	}
	event.Purpose = dns.PurposeApplication
	if label := dnswire.Purpose(ctx); label != "" {
		event.Purpose = dns.SummaryPurpose(label)
	}
	event.Scope = observe.ScopeFromContext(ctx)
	event.LookupID = dnswire.ObservationID()
	event.QuestionID = dnswire.ObservationID()
	event.Duration = time.Since(started)
	hook(event)
}

func (client *Client) queryPolicy() dnswire.QueryPolicy {
	return dnswire.QueryPolicy{
		Domain:        client.options.Domain,
		NamespaceOnly: client.options.QualificationPolicy == QualificationNamespaceOnly,
		Optimistic:    client.options.QualificationPolicy == QualificationOptimistic,
	}
}
