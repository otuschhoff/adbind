package keytabutil

import (
	"os"
	"strings"
	"testing"

	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestLiveSelectedPrincipalHasUsableExactKeytabIdentity(t *testing.T) {
	path, realm := os.Getenv("ADBIND_LIVE_KEYTAB"), os.Getenv("ADBIND_LIVE_AD_DOMAIN")
	if path == "" || realm == "" {
		t.Skip("explicit consenting keytab metadata fixture required")
	}

	kt, err := keytab.Load(path)
	if err != nil {
		t.Fatal("cannot read designated keytab")
	}
	defer func() {
		for i := range kt.Entries {
			clear(kt.Entries[i].Key.KeyValue)
		}
	}()
	selection, err := SelectPrincipal(Metadata(kt), "", "W14-QUALIFIER", realm)
	if err != nil {
		t.Fatal(err)
	}
	account, selectedRealm, ok := strings.Cut(selection.Principal, "@")
	if !ok {
		t.Fatal("selected identity is not qualified")
	}
	identity := types.NewPrincipalName(1, account)
	for _, entry := range kt.Entries {
		if !usableKey(EntryMetadata{Enctype: entry.Key.KeyType, KeyLength: len(entry.Key.KeyValue)}) {
			continue
		}
		if _, _, err := kt.GetEncryptionKey(identity, selectedRealm, 0, entry.Key.KeyType); err == nil {
			return
		}
	}
	t.Fatal("selected principal cannot retrieve an AES key using the runtime keytab API")
}

func usableKey(entry EntryMetadata) bool {
	switch entry.Enctype {
	case 17, 18, 19, 20:
	default:
		return false
	}
	etype, err := crypto.GetEtype(entry.Enctype)
	return err == nil && etype != nil && entry.KeyLength == etype.GetKeyByteSize()
}
