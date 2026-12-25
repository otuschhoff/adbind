package krb5

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

// clientKDCTransport carries vendor requests using the active operation context.
type clientKDCTransport interface {
	clientTransport
	http.RoundTripper
}

// authenticateKeytab performs an AS exchange without starting a login renewal worker.
func authenticateKeytab(username, realm string, kt *keytab.Keytab, config *krbconfig.Config, transport clientKDCTransport) (*client.Client, *clientControl, error) {
	recorded := &recordedTransport{clientKDCTransport: transport}
	login, err := client.NewWithKeytab(username, realm, kt, config, client.DisablePAReqEncPARep(true), client.KKDCPClient(&http.Client{Transport: recorded}))
	if err != nil {
		return nil, nil, fmt.Errorf("create Kerberos keytab client: %w", err)
	}
	return authenticate(login, config, recorded)
}

func authenticate(login *client.Client, config *krbconfig.Config, recorded *recordedTransport) (*client.Client, *clientControl, error) {
	defer recorded.ClearContext()
	defer login.Destroy()
	snapshot, err := loginSnapshot(login)
	if err != nil {
		if recorded.Cause() == nil {
			return nil, nil, errors.Join(kerberos.ErrAuthentication, err)
		}
		return nil, nil, transportError(err, recorded)
	}
	value, err := client.NewFromCCache(snapshot, config, client.DisablePAReqEncPARep(true), client.KKDCPClient(&http.Client{Transport: recorded}))
	if err != nil {
		if value != nil {
			value.Destroy()
		}
		eraseCredentialExport(snapshot)
		return nil, nil, fmt.Errorf("authenticated Kerberos snapshot invalid: %w", err)
	}
	var expiry time.Time
	for _, entry := range snapshot.GetEntries() {
		if len(entry.Server.PrincipalName.NameString) > 0 && strings.EqualFold(entry.Server.PrincipalName.NameString[0], "krbtgt") &&
			(expiry.IsZero() || entry.EndTime.Before(expiry)) {
			expiry = entry.EndTime
		}
	}
	if expiry.IsZero() {
		value.Destroy()
		eraseCredentialExport(snapshot)
		return nil, nil, errors.New("authenticated Kerberos snapshot has no TGT expiry")
	}
	return value, &clientControl{transport: recorded, snapshot: snapshot, expires: expiry}, nil
}

func loginSnapshot(login *client.Client) (*credentials.CCache, error) {
	if ok, err := login.IsConfigured(); !ok {
		return nil, err //nolint:wrapcheck // Preserve the vendor configuration error.
	}
	creds := login.Credentials()
	request, err := messages.NewASReqForTGT(creds.Domain(), login.Config(), creds.CName())
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the request construction error for classification.
	}
	if creds.HasKeytab() {
		available := creds.Keytab().ETypesForPrincipal(keytab.Principal{
			Realm: creds.Domain(), Components: creds.CName().NameString,
			NameType: creds.CName().NameType,
		})
		request.ReqBody.EType = slices.DeleteFunc(slices.Clone(request.ReqBody.EType), func(id int32) bool {
			return !slices.Contains(available, id)
		})
		if len(request.ReqBody.EType) == 0 {
			return nil, errors.New("no supported encryption types (config file error?)")
		}
	}
	reply, err := login.ASExchange(creds.Domain(), request, 0)
	if err != nil {
		clear(reply.DecryptedEncPart.Key.KeyValue)
		return nil, err //nolint:wrapcheck // The caller classifies the original AS exchange error.
	}
	defer clear(reply.DecryptedEncPart.Key.KeyValue)
	return tgtSnapshot(login, reply)
}

func tgtSnapshot(login *client.Client, reply messages.ASRep) (*credentials.CCache, error) {
	if len(reply.Ticket.SName.NameString) == 0 || !strings.EqualFold(reply.Ticket.SName.NameString[0], "krbtgt") {
		return nil, errors.New("authenticated Kerberos snapshot has no TGT")
	}
	ticket, err := reply.Ticket.Marshal()
	if err != nil {
		return nil, fmt.Errorf("authenticated Kerberos TGT encoding failed: %w", err)
	}
	creds := login.Credentials()
	snapshot := credentials.NewCCache(creds.CName(), creds.Domain())
	snapshot.SetKDCTimeOffset(login.KDCTimeOffset())
	part := reply.DecryptedEncPart
	part.Key.KeyValue = slices.Clone(part.Key.KeyValue)
	part.Flags.Bytes = slices.Clone(part.Flags.Bytes)
	part.CAddr = slices.Clone(part.CAddr)
	for index := range part.CAddr {
		part.CAddr[index].Address = slices.Clone(part.CAddr[index].Address)
	}
	server := reply.Ticket.SName
	server.NameString = slices.Clone(server.NameString)
	snapshot.AddCredential(&credentials.Credential{
		Client: snapshot.DefaultPrincipal, Server: credentials.Principal{Realm: reply.Ticket.Realm, PrincipalName: server},
		Key: part.Key, AuthTime: part.AuthTime, StartTime: part.StartTime, EndTime: part.EndTime,
		RenewTill: part.RenewTill, TicketFlags: part.Flags, Addresses: part.CAddr, Ticket: ticket,
	})
	return snapshot, nil
}
