package sspimachine

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/ldap/v3"
)

type qualificationLDAP interface {
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
	Close() error
}

func qualificationReadDC(ctx context.Context, connection qualificationLDAP, dc string) error {
	closed := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() { closed <- connection.Close() })
	result, err := connection.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		1, 2, false, "(objectClass=*)", []string{"dnsHostName"}, nil))
	if !stop() {
		err = errors.Join(err, <-closed)
	}
	if ctx.Err() != nil {
		err = errors.Join(err, ctx.Err())
	}
	if err != nil {
		return err
	}
	if result == nil || len(result.Entries) != 1 || result.Entries[0] == nil || len(result.Referrals) != 0 ||
		!strings.EqualFold(result.Entries[0].GetEqualFoldAttributeValue("dnsHostName"), dc) {
		return errors.New("protected native read did not return the pinned DC")
	}
	return nil
}

type qualificationLDAPFixture struct {
	cancel    context.CancelFunc
	searchErr error
	closeErr  error
}

func (f qualificationLDAPFixture) Search(*ldap.SearchRequest) (*ldap.SearchResult, error) {
	f.cancel()
	return nil, f.searchErr
}

func (f qualificationLDAPFixture) Close() error { return f.closeErr }

func TestQualificationReadKeepsCancellationAndCloseErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fixture := qualificationLDAPFixture{
		cancel:    cancel,
		searchErr: errors.New("synthetic read failure"),
		closeErr:  errors.New("synthetic close failure"),
	}
	err := qualificationReadDC(ctx, fixture, "dc.example.test")
	if !errors.Is(err, context.Canceled) || !errors.Is(err, fixture.searchErr) || !errors.Is(err, fixture.closeErr) {
		t.Fatalf("qualification read hid an error: %v", err)
	}
}
