package krb5

import (
	"github.com/otuschhoff/adbind/ad/kerberos/gssapi"
	"github.com/otuschhoff/gokrb5/v8/client"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

type (
	gssapiClient = gssapi.Initiator
	// GSSAPIClient implements the GSSAPI SASL security context used for LDAP.
	GSSAPIClient = gssapi.Initiator
)

// MaxSASLToken is the maximum accepted GSSAPI SASL token size.
const MaxSASLToken = gssapi.MaxSASLToken

// NewGSSAPIClient creates a GSSAPI security context from an issued ticket.
func NewGSSAPIClient(value *client.Client, ticket messages.Ticket, key types.EncryptionKey, _ bool) *GSSAPIClient {
	return gssapi.NewInitiator(value, ticket, key, nil)
}

func newLeasedGSSAPIClient(lease *ClientLease, ticket messages.Ticket, key types.EncryptionKey) *GSSAPIClient {
	return gssapi.NewInitiator(lease.Client, ticket, key, lease.Release)
}
