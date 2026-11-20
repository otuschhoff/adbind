package krb5

import (
	credential "github.com/otuschhoff/adbind/ad/compat/credential"
	"github.com/otuschhoff/gokrb5/v8/client"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

type (
	gssapiClient = credential.GSSAPIClient
	GSSAPIClient = credential.GSSAPIClient
)

const MaxSASLToken = credential.MaxSASLToken

func NewGSSAPIClient(value *client.Client, ticket messages.Ticket, key types.EncryptionKey, debug bool) *GSSAPIClient {
	return credential.NewGSSAPIClient(value, ticket, key, debug)
}
