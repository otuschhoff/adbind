// Package credential manages Kerberos client snapshots, leases, and GSSAPI contexts.
package credential

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/pkinit"
	"github.com/otuschhoff/gokrb5/v9/types"
)

// ErrAuthentication identifies a KDC authentication rejection.
var ErrAuthentication = errors.New("kerberos authentication failed")

// KDCTransport carries vendor requests using the active operation context.
type KDCTransport interface {
	Transport
	http.RoundTripper
}

// Authenticate performs an AS exchange without starting a login renewal worker.
func Authenticate(username, realm string, kt *keytab.Keytab, config *krbconfig.Config, transport KDCTransport) (*client.Client, *Control, error) {
	recorded := &recordedTransport{KDCTransport: transport}
	login, err := client.NewWithKeytab(username, realm, kt, config, client.DisablePAReqEncPARep(true), client.KKDCPClient(&http.Client{Transport: recorded}))
	if err != nil {
		return nil, nil, fmt.Errorf("create Kerberos keytab client: %w", err)
	}
	return authenticate(login, config, recorded)
}

// AuthenticatePassword retains only the authenticated snapshot, not a renewal worker.
func AuthenticatePassword(username, realm, password string, config *krbconfig.Config, transport KDCTransport) (*client.Client, *Control, error) {
	recorded := &recordedTransport{KDCTransport: transport}
	login, err := client.NewWithPassword(username, realm, password, config, client.DisablePAReqEncPARep(true), client.KKDCPClient(&http.Client{Transport: recorded}))
	if err != nil {
		return nil, nil, fmt.Errorf("create Kerberos password client: %w", err)
	}
	return authenticate(login, config, recorded)
}

// AuthenticatePKINIT performs an RFC 4556 / [MS-PKCA] PKINIT AS exchange using
// cert and retains only the authenticated TGT snapshot.
func AuthenticatePKINIT(
	username, realm string,
	cert *tls.Certificate,
	anchors *x509.CertPool,
	config *krbconfig.Config,
	transport KDCTransport,
) (*client.Client, *Control, error) {
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, nil, errors.New("PKINIT requires a client certificate")
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok || signer == nil {
		return nil, nil, errors.New("PKINIT client certificate private key must implement crypto.Signer")
	}
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, nil, fmt.Errorf("parse PKINIT leaf certificate: %w", err)
		}
	}
	chain := make([]*x509.Certificate, 0, len(cert.Certificate)-1)
	for i, der := range cert.Certificate[1:] {
		ic, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, fmt.Errorf("parse PKINIT intermediate certificate %d: %w", i+1, err)
		}
		chain = append(chain, ic)
	}
	identity, err := pkinit.NewIdentity(leaf, chain, signer, false)
	if err != nil {
		return nil, nil, fmt.Errorf("build PKINIT identity: %w", err)
	}
	recorded := &recordedTransport{KDCTransport: transport}
	princ := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, username)
	opts := []client.Option{
		client.DisablePAReqEncPARep(true),
		client.KKDCPClient(&http.Client{Transport: recorded}),
		client.PKINITIdentity(identity),
		client.PKINITKDCCertificatePolicy(pkinit.KDCCertificatePolicy{
			Roots: anchors,
			Realm: realm,
		}),
	}
	if anchors != nil {
		opts = append(opts, client.PKINITAnchors(anchors))
	}
	login, err := client.NewFromPrincipalName(princ, realm, config, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("create Kerberos PKINIT client: %w", err)
	}
	return authenticate(login, config, recorded)
}

func authenticate(login *client.Client, config *krbconfig.Config, recorded *recordedTransport) (*client.Client, *Control, error) {
	defer recorded.ClearContext()
	defer login.Destroy()
	snapshot, err := loginSnapshot(login)
	if err != nil {
		if recorded.Cause() == nil {
			return nil, nil, errors.Join(ErrAuthentication, err)
		}
		return nil, nil, transportError(err, recorded)
	}
	value, err := client.NewFromCCache(snapshot, config, client.DisablePAReqEncPARep(true), client.KKDCPClient(&http.Client{Transport: recorded}))
	if err != nil {
		if value != nil {
			value.Destroy()
		}
		EraseCredentialExport(snapshot)
		return nil, nil, fmt.Errorf("authenticated Kerberos snapshot invalid: %w", err)
	}
	var expiry time.Time
	for _, entry := range snapshot.GetEntries() {
		if len(entry.Server.PrincipalName.NameString) > 0 && entry.Server.PrincipalName.NameString[0] == "krbtgt" &&
			(expiry.IsZero() || entry.EndTime.Before(expiry)) {
			expiry = entry.EndTime
		}
	}
	if expiry.IsZero() {
		value.Destroy()
		EraseCredentialExport(snapshot)
		return nil, nil, errors.New("authenticated Kerberos snapshot has no TGT expiry")
	}
	return value, &Control{Transport: recorded, Snapshot: snapshot, Expires: expiry}, nil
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
