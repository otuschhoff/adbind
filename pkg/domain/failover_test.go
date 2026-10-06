package domain

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

func TestIsRetryableLDAPError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "connection closed", err: errString("LDAP Result Code 200 \"Network Error\": ldap: connection closed"), want: true},
		{name: "network error", err: errString("network error"), want: true},
		{name: "closed network connection", err: errString("use of closed network connection"), want: true},
		{name: "broken pipe", err: errString("write: broken pipe"), want: true},
		{name: "non retryable", err: errString("LDAP Result Code 32 \"No Such Object\""), want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRetryableLDAPError(tc.err); got != tc.want {
				t.Fatalf("isRetryableLDAPError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestWithLDAPFailoverNoClients(t *testing.T) {
	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	_, gotErr := withLDAPFailover(d, "user lookup for tool", "tool", func(client *ldapclient.ADClient) (*ldapclient.UserInfo, error) {
		return nil, nil
	})
	if gotErr == nil {
		t.Fatal("withLDAPFailover() error = nil, want helpful no-client error")
	}
	if !strings.Contains(gotErr.Error(), "no LDAP DC connection available") {
		t.Fatalf("withLDAPFailover() error = %q, want no-client explanation", gotErr)
	}
}

func TestWithLDAPFailoverAggregatesNonRetryableErrorsAcrossServers(t *testing.T) {
	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	first := &ldapclient.ADClient{}
	second := &ldapclient.ADClient{}
	d.dcClients["dc1.testdomain.local"] = first
	d.dcClients["dc2.testdomain.local"] = second

	var calls atomic.Int32
	_, _, gotErr := withLDAPFailoverTimedContext(context.Background(), d, "user lookup for tool", "tool", func(_ context.Context, client *ldapclient.ADClient) (*ldapclient.UserInfo, error) {
		calls.Add(1)
		switch client {
		case first:
			return nil, errString("LDAP Result Code 32 \"No Such Object\"")
		case second:
			return nil, errString("LDAP Result Code 49 \"Invalid Credentials\"")
		default:
			return nil, fmt.Errorf("unexpected client %p", client)
		}
	})
	if gotErr == nil {
		t.Fatal("withLDAPFailover() error = nil, want aggregated failure")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("withLDAPFailover() calls = %d, want 2", got)
	}
	if !strings.Contains(gotErr.Error(), "failed across 2 LDAP DCs") {
		t.Fatalf("withLDAPFailover() error = %q, want aggregated explanation", gotErr)
	}
	if !strings.Contains(gotErr.Error(), "dc1.testdomain.local") || !strings.Contains(gotErr.Error(), "dc2.testdomain.local") {
		t.Fatalf("withLDAPFailover() error = %q, want explicit failing DC names", gotErr)
	}
	if len(d.dcClients) != 2 {
		t.Fatalf("dcClients len = %d, want 2 after non-retryable error", len(d.dcClients))
	}
}

func TestWithLDAPFailoverReturnsParallelSuccess(t *testing.T) {
	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	first := &ldapclient.ADClient{}
	second := &ldapclient.ADClient{}
	d.dcClients["dc1.testdomain.local"] = first
	d.dcClients["dc2.testdomain.local"] = second

	result, _, gotErr := withLDAPFailoverTimedContext(context.Background(), d, "user lookup for tool", "tool", func(ctx context.Context, client *ldapclient.ADClient) (*ldapclient.UserInfo, error) {
		switch client {
		case first:
			<-ctx.Done()
			return nil, ctx.Err()
		case second:
			return &ldapclient.UserInfo{Username: "tool"}, nil
		default:
			return nil, fmt.Errorf("unexpected client %p", client)
		}
	})
	if gotErr != nil {
		t.Fatalf("withLDAPFailover() error = %v, want success", gotErr)
	}
	if result == nil || result.Username != "tool" {
		t.Fatalf("withLDAPFailover() result = %#v, want username tool", result)
	}
}

type errString string

func TestDomainQueryBudgetCancelsAndJoinsWorkers(t *testing.T) {
	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatal(err)
	}
	d.dcClients["dc1.testdomain.local"] = &ldapclient.ADClient{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	exited := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, _, err := withLDAPFailoverTimedContext(ctx, d, "hung lookup", "tool", func(ctx context.Context, _ *ldapclient.ADClient) (bool, error) {
			defer close(exited)
			close(entered)
			<-ctx.Done()
			return false, ctx.Err()
		})
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("worker not started")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancellation lost")
		}
	case <-time.After(time.Second):
		t.Fatal("query not bounded")
	}
	select {
	case <-exited:
	default:
		t.Fatal("query returned with leaked worker")
	}
}

func TestLateLDAPFailureCannotRetireReplacement(t *testing.T) {
	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatal(err)
	}
	previous := &ldapclient.ADClient{}
	replacement := &ldapclient.ADClient{}
	d.dcClients["127.0.0.1"] = previous
	_, _, err = withLDAPFailoverTimedContext(context.Background(), d, "generation test", "tool", func(_ context.Context, client *ldapclient.ADClient) (bool, error) {
		if client != previous {
			t.Fatal("wrong generation dispatched")
		}
		d.mu.Lock()
		d.dcClients["127.0.0.1"] = replacement
		d.mu.Unlock()
		return false, errString("network error")
	})
	if err == nil {
		t.Fatal("failed lookup succeeded")
	}
	if d.dcClients["127.0.0.1"] != replacement {
		t.Fatal("late failure retired a replacement")
	}
}

func (e errString) Error() string {
	return string(e)
}
