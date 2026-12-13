package directory_test

import (
	"context"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

func TestFormatFunctionalLevel(t *testing.T) {
	t.Parallel()
	if got := directory.FormatFunctionalLevel(""); got != "" {
		t.Fatalf("empty = %q", got)
	}
	if got := directory.FormatFunctionalLevel("7"); got != "Windows Server 2016 (7)" {
		t.Fatalf("7 = %q", got)
	}
	if got := directory.FormatFunctionalLevel("999"); got != "Unknown (999)" {
		t.Fatalf("999 = %q", got)
	}
}

func TestInspectDomainCapturesSubErrors(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	q := funcQuerier(func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
		return nil, boom
	})
	got := directory.InspectDomain(t.Context(), q, "DC=example,DC=test")
	if got.DomainDN != "DC=example,DC=test" {
		t.Fatalf("DomainDN = %q", got.DomainDN)
	}
	if !errors.Is(got.RootDSEErr, boom) || !errors.Is(got.MetadataErr, boom) || !errors.Is(got.ControllersErr, boom) {
		t.Fatalf("sub-errors = (%v, %v, %v)", got.RootDSEErr, got.MetadataErr, got.ControllersErr)
	}
}
