package librarycontract

import (
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/ad/client"
	"github.com/otuschhoff/adbind/ad/directory"
)

func TestSDKCombinedNeverGuessesMissingOrMalformedNamingContext(t *testing.T) {
	for _, scenario := range []struct {
		base string
		want error
	}{{"", directory.ErrMissingAttribute}, {"invalidDN", directory.ErrMalformed}} {
		t.Run(scenario.base, func(t *testing.T) {
			options, _ := combinedFixtureMetadata(t, scenario.base)
			owner, err := client.NewKeytab(options)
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
