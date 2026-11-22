package ldapclient

import (
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/gokrb5/v8/client"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

type gssapiTicketClient = krb5.GSSAPIClient

func newGSSAPITicketClient(value *client.Client, ticket messages.Ticket, key types.EncryptionKey, debug bool) *gssapiTicketClient {
	return krb5.NewGSSAPIClient(value, ticket, key, debug)
}

// NewGSSAPITicketClient creates a GSSAPI bind context using an already acquired
// service ticket and its session key instead of fetching credentials.
func NewGSSAPITicketClient(value *client.Client, ticket messages.Ticket, key types.EncryptionKey, debug bool) *gssapiTicketClient {
	return newGSSAPITicketClient(value, ticket, key, debug)
}
