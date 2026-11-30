package krb5

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/otuschhoff/adbind/ad/kerberos"
)

func TestSDKCredentialsCannotReconfigureAppService(t *testing.T) {
	app := new(Owner)
	defaultOwner := app.Service()
	cleanupGenerationService(t, defaultOwner)
	before, configured := defaultOwner.getClientConfig()
	active := defaultOwner.getActiveClient()
	owner, err := kerberos.New(kerberos.Options{
		Keytab: filepath.Join(t.TempDir(), "absent.keytab"), Principal: "separate@OTHER.TEST",
		KDCProvider: kerberos.KDCProviderFunc(func(context.Context, string) ([]string, error) {
			t.Error("missing keytab reached network")
			return nil, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if lease, err := owner.Acquire(t.Context()); err == nil || lease != nil {
		t.Fatal("missing explicit keytab accepted")
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	after, stillConfigured := defaultOwner.getClientConfig()
	if app.Service() != defaultOwner || before != after || configured != stillConfigured || active != defaultOwner.getActiveClient() {
		t.Fatal("SDK construction/use/shutdown changed the daemon default service")
	}
}
