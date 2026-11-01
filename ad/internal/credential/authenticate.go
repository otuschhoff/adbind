package credential

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/otuschhoff/gokrb5/v8/client"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

var ErrAuthentication = errors.New("kerberos authentication failed")

type KDCTransport interface {
	Transport
	http.RoundTripper
}

// Authenticate disables renewal workers by transferring only an owned snapshot.
func Authenticate(username, realm string, kt *keytab.Keytab, config *krbconfig.Config, transport KDCTransport) (*client.Client, *Control, error) {
	recorded := &recordedTransport{KDCTransport: transport}
	login := client.NewWithKeytab(username, realm, kt, config, client.DisablePAReqEncPARep(true), client.KKDCPClient(&http.Client{Transport: recorded}))
	return authenticate(login, config, recorded)
}

// AuthenticatePassword retains only the authenticated snapshot, not a renewal worker.
func AuthenticatePassword(username, realm, password string, config *krbconfig.Config, transport KDCTransport) (*client.Client, *Control, error) {
	recorded := &recordedTransport{KDCTransport: transport}
	login := client.NewWithPassword(username, realm, password, config, client.DisablePAReqEncPARep(true), client.KKDCPClient(&http.Client{Transport: recorded}))
	return authenticate(login, config, recorded)
}

func authenticate(login *client.Client, config *krbconfig.Config, recorded *recordedTransport) (*client.Client, *Control, error) {
	defer recorded.ClearContext()
	defer login.Destroy()
	if err := login.AffirmLogin(); err != nil {
		if recorded.Cause() == nil {
			return nil, nil, errors.Join(ErrAuthentication, err)
		}
		return nil, nil, transportError(err, recorded)
	}
	snapshot, err := login.CCache()
	if err != nil {
		return nil, nil, fmt.Errorf("authenticated Kerberos snapshot unavailable: %w", err)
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
		return nil, nil, fmt.Errorf("authenticated Kerberos snapshot has no TGT expiry")
	}
	return value, &Control{Transport: recorded, Snapshot: snapshot, Expires: expiry}, nil
}
