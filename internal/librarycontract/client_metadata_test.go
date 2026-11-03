package librarycontract

import (
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
)

func TestSDKCombinedNeverGuessesMissingOrMalformedNamingContext(t *testing.T) {
	t.Parallel()
	for _, scenario := range []struct {
		base string
		want error
	}{{"", directory.ErrMissingAttribute}, {"invalidDN", directory.ErrMalformed}} {
		t.Run(scenario.base, func(t *testing.T) {
			options, _ := combinedFixtureMetadata(t, scenario.base)
			owner, err := adclient.NewKeytab(options)
			if err != nil {
				t.Fatal(err)
			}
			cleanupCombined(t, owner.Close)
			if value, err := readRecipient(t.Context(), owner, "alice"); value != "" || !errors.Is(err, scenario.want) || errors.Is(err, directory.ErrNotFound) {
				t.Fatal("unconfirmed naming context became guessed scope or absence", value, err)
			}
		})
	}
}
