package krb5

import (
	credential "github.com/otuschhoff/adbind/ad/compat/credential"
	"github.com/otuschhoff/gokrb5/v8/client"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

type (
	gssapiClient = credential.GSSAPIClient
	// GSSAPIClient implements the GSSAPI SASL security context used for LDAP.
	GSSAPIClient = credential.GSSAPIClient
)

// MaxSASLToken is the maximum accepted GSSAPI SASL token size.
const MaxSASLToken = credential.MaxSASLToken

// NewGSSAPIClient creates a GSSAPI security context from an issued ticket.
func NewGSSAPIClient(value *client.Client, ticket messages.Ticket, key types.EncryptionKey, debug bool) *GSSAPIClient {
	return credential.NewGSSAPIClient(value, ticket, key, debug)
}
