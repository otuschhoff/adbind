package addns

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/internal/operationbudget"
)

func TestCachedDiscoveryProducerHonorsReadProfileBudget(t *testing.T) {
	t.Parallel()
	f, owner, resolver := newCacheFixtureWithTimeout(t, 30*time.Second)
	if _, err := owner.Refresh(t.Context()); err != nil {
		t.Fatal("namespace qualification failed", err)
	}
	const delay = 700 * time.Millisecond
	f.setHook(func(ctx context.Context, question cacheQuestion, response *dnsmessage.Message) error {
		if (question.kind != dnsmessage.TypeA && question.kind != dnsmessage.TypeAAAA) ||
			(question.name != "dc.example.test" && !strings.HasPrefix(question.name, "hop")) {
			return nil
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
		for hop := range 3 {
			name := "dc.example.test"
			if hop > 0 {
				name = fmt.Sprintf("hop%d.example.test", hop)
			}
			if question.name == name {
				response.Authorities = nil
				response.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name + "."), Class: dnsmessage.ClassINET, TTL: 300},
					Body:   &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(fmt.Sprintf("hop%d.example.test.", hop+1))},
				}}
				return nil
			}
		}
		return nil
	})
	started := time.Now()
	ctx := operationbudget.With(t.Context(), 30*time.Second)
	if addresses, err := resolver.LookupHost(ctx, "dc.example.test"); err != nil || len(addresses) == 0 {
		t.Fatal("profile-scoped discovery failed", addresses, err)
	}
	if elapsed := time.Since(started); elapsed < 8*delay {
		t.Fatal("fixture did not exercise a discovery dependency chain longer than five seconds", elapsed)
	}
}
