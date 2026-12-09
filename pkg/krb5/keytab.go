package krb5

import (
	"github.com/otuschhoff/adbind/internal/fileguard"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

const clientKeytabMaxBytes int64 = 1 << 20

// loadClientKeytab returns key material owned by the caller, which must erase it.
func loadClientKeytab(path string) (*keytab.Keytab, error) {
	body, err := fileguard.ReadPrivateFile(path, clientKeytabMaxBytes)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the file policy error until the caller adds context.
	}
	defer clear(body)
	kt := keytab.New()
	if err := kt.Unmarshal(body); err != nil {
		eraseClientKeytab(kt)
		return nil, err //nolint:wrapcheck // Preserve the decode error until the caller adds context.
	}
	return kt, nil
}

func eraseClientKeytab(kt *keytab.Keytab) {
	if kt == nil {
		return
	}
	for i := range kt.Entries {
		clear(kt.Entries[i].Key.KeyValue)
		kt.Entries[i].Key.KeyValue = nil
	}
}
