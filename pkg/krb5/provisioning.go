package krb5

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/patype"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
	"github.com/otuschhoff/ldap/v3"
)

type provisioningTransport struct {
	transport contextKDCTransport
	hint      *messages.KRBError
	requests  int
}

// ValidateProvisioningLDAP independently logs in with candidate keys and runs
// the directory proof over mutually authenticated AES GSS confidentiality.
func ValidateProvisioningLDAP(ctx context.Context, appLogger *logging.Logger, account, realm, dc string, data []byte, proof func(*ldap.Conn) error) (retErr error) {
	if ctx == nil || proof == nil || len(data) == 0 || len(data) > 65536 {
		return errors.New("bounded candidate keys and directory proof required")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	k := keytab.New()
	if err := k.Unmarshal(data); err != nil {
		return errors.New("candidate keytab is invalid")
	}
	defer func() {
		for _, entry := range k.Entries {
			clear(entry.Key.KeyValue)
		}
	}()
	if !isConfirmedProvisioningKey(k, account+"@"+realm) {
		return errors.New("candidate must contain exactly the confirmed AES256 machine key")
	}
	c, err := newProvisioningKrbClient(ctx, appLogger, account, realm, dc, k)
	if err != nil {
		return errors.New("candidate machine Kerberos client setup failed")
	}
	defer c.Destroy()
	if loginErr := c.Login(); loginErr != nil {
		return errors.New("selected DC did not validate candidate machine TGT")
	}
	spn := "ldap/" + dc
	ticket, key, err := c.GetServiceTicket(spn)
	if err != nil || ticket.Realm != realm || !isProvisioningAES(ticket.EncPart.EType) || !isProvisioningAES(key.KeyType) {
		clear(key.KeyValue)
		return errors.New("selected DC did not issue a protected machine LDAP ticket")
	}
	defer clear(key.KeyValue)
	context := NewGSSAPIClient(c, ticket, key, false)
	if requireConfidentialityErr := context.RequireConfidentiality(); requireConfidentialityErr != nil {
		_ = context.DeleteSecContext()
		return errors.New("candidate machine LDAP confidentiality is unavailable")
	}
	conn, raw, err := ldaptransport.DialSealed(ctx, "ldap://"+dc, nil, nil, nil,
		ldaptransport.SealedBind{Client: context, SPN: spn + "@" + realm, Proxy: true})
	if err != nil {
		return errors.New("candidate protected machine LDAP bind failed")
	}
	defer func() { retErr = errors.Join(retErr, conn.Close()) }()
	stop := netutil.CloseOnCancel(ctx, raw)
	defer stop()
	if err := proof(conn); err != nil {
		return errors.New("candidate protected machine LDAP identity proof failed")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("finish provisioning LDAP verification: %w", err)
	}
	return nil
}

func newProvisioningKrbClient(ctx context.Context, appLogger *logging.Logger, account, realm, dc string, k *keytab.Keytab) (*client.Client, error) {
	config := krbconfig.New()
	builder := NewConfigBuilder(appLogger)
	builder.EnsureTGSOptions(config)
	config.LibDefaults.DefaultRealm = realm
	config.LibDefaults.Canonicalize = false
	config.LibDefaults.DefaultTktEnctypes = []string{"aes256-cts-hmac-sha1-96"}
	config.LibDefaults.DefaultTktEnctypeIDs = []int32{18}
	builder.EnsureRealm(config, realm, contextKDCURL)
	restrictContextKDCs(config)
	c, err := client.NewWithKeytab(account, realm, k, config, client.DisablePAReqEncPARep(true),
		client.KKDCPClient(&http.Client{Transport: contextKDCTransport{ctx: ctx, override: dc, homeRealm: realm}}))
	if err != nil {
		return nil, fmt.Errorf("create provisioning Kerberos client: %w", err)
	}
	return c, nil
}

func isConfirmedProvisioningKey(k *keytab.Keytab, principal string) bool {
	if len(k.Entries) != 1 {
		return false
	}
	entry := k.Entries[0]
	return entry.Principal.String() == principal && entry.Key.KeyType == 18 &&
		entry.KVNO != 0 && len(entry.Key.KeyValue) == 32
}

func isProvisioningAES(enctype int32) bool {
	return enctype == 17 || enctype == 18
}

// RoundTrip limits provisioning exchanges to the selected bounded KDC path.
func (t *provisioningTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	t.requests++
	if t.requests > 2 {
		closeErr := request.Body.Close()
		return nil, errors.Join(errors.New("provisioning permits one KDC hint and one password proof on the selected DC"), closeErr)
	}
	response, err := t.transport.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	encoded, err := io.ReadAll(io.LimitReader(response.Body, maxKRBFrame+4097))
	closeErr := response.Body.Close()
	if err != nil || closeErr != nil || len(encoded) > maxKRBFrame+4096 {
		return nil, errors.New("invalid bounded provisioning KDC response")
	}
	var proxy types.KDCProxyMessage
	if unmarshalErr := proxy.Unmarshal(encoded); unmarshalErr != nil {
		return nil, errors.New("invalid provisioning KDC envelope")
	}
	payload, err := proxy.KerberosMessage()
	if err != nil {
		return nil, errors.New("invalid provisioning KDC message")
	}
	var hint messages.KRBError
	if hint.Unmarshal(payload) == nil {
		if t.requests != 1 || hint.ErrorCode != errorcode.KDC_ERR_PREAUTH_REQUIRED ||
			confirmedAESHint(&hint) != nil {
			return nil, errors.New("provisioning KDC did not provide a usable explicit AES salt")
		}
		t.hint = &hint
	} else if t.requests != 2 || t.hint == nil {
		return nil, errors.New("provisioning requires a fresh explicit salt before password proof")
	}
	response.Body = io.NopCloser(bytes.NewReader(encoded))
	return response, nil
}

func confirmedAESHint(hint *messages.KRBError) error {
	if hint == nil || hint.ErrorCode != errorcode.KDC_ERR_PREAUTH_REQUIRED || len(hint.EData) > 65536 {
		return errors.New("explicit AES preauthentication hints required")
	}
	var sequence types.PADataSequence
	if sequence.Unmarshal(hint.EData) != nil {
		return errors.New("invalid preauthentication hints")
	}
	found := false
	for _, pa := range sequence {
		if pa.PADataType != patype.PA_ETYPE_INFO2 {
			continue
		}
		info, err := pa.GetETypeInfo2()
		if err != nil {
			return errors.New("invalid AES salt hints")
		}
		found, err = scanAES256Hints(info, found)
		if err != nil {
			return err
		}
	}
	if !found {
		return errors.New("no explicit AES256 salt supplied by the KDC")
	}
	return nil
}

func scanAES256Hints(info types.ETypeInfo2, found bool) (bool, error) {
	for _, entry := range info {
		if entry.EType != 18 {
			continue
		}
		if found || entry.Salt == "" || len(entry.Salt) > 1024 ||
			strings.ContainsRune(entry.Salt, 0) || len(entry.S2KParams) != 0 && string(entry.S2KParams) != "\x00\x00\x10\x00" {
			return false, errors.New("ambiguous or unsupported AES salt/derivation parameters")
		}
		found = true
	}
	return found, nil
}

func validateProvisioningInputs(ctx context.Context, account, realm, dc string, kvno uint32, password []byte) error {
	if ctx == nil || ctx.Err() != nil || kvno == 0 || kvno > math.MaxInt32 || len(password) < 32 {
		return errors.New("provisioning requires exact machine account, realm, DC and confirmed KVNO")
	}
	if account == "" || !strings.HasSuffix(account, "$") || strings.ContainsAny(account, `/@\`+"\x00\r\n") {
		return errors.New("provisioning requires exact machine account, realm, DC and confirmed KVNO")
	}
	if realm == "" || realm != strings.ToUpper(realm) || dc == "" ||
		!strings.HasSuffix(strings.ToLower(dc), "."+strings.ToLower(realm)) {
		return errors.New("provisioning requires exact machine account, realm, DC and confirmed KVNO")
	}
	return nil
}

func validProvisioningASReply(reply messages.ASRep, hint *messages.KRBError, account, realm string, kvno uint32) bool {
	return hint != nil &&
		kvno <= math.MaxInt32 &&
		reply.EncPart.EType == 18 &&
		reply.EncPart.KVNO == int(kvno) &&
		reply.CRealm == realm &&
		len(reply.CName.NameString) == 1 &&
		reply.CName.NameString[0] == account &&
		isProvisioningAES(reply.Ticket.EncPart.EType) &&
		reply.DecryptedEncPart.Key.KeyType == 18
}

// DeriveProvisioningKeytab uses the selected DC's explicit salt, verifies the
// resulting AS reply, and emits only that proven AES256 machine key. It never
// guesses an AD computer salt or writes a local artifact.
func DeriveProvisioningKeytab(ctx context.Context, appLogger *logging.Logger, account, realm, dc string, kvno uint32, password []byte) ([]byte, error) {
	if err := validateProvisioningInputs(ctx, account, realm, dc, kvno, password); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	builder := NewConfigBuilder(appLogger)
	config := krbconfig.New()
	builder.EnsureTGSOptions(config)
	config.LibDefaults.DefaultRealm = realm
	config.LibDefaults.Canonicalize = false
	config.LibDefaults.DefaultTktEnctypes = []string{"aes256-cts-hmac-sha1-96"}
	config.LibDefaults.DefaultTktEnctypeIDs = []int32{18}
	builder.EnsureRealm(config, realm, contextKDCURL)
	restrictContextKDCs(config)
	transport := &provisioningTransport{transport: contextKDCTransport{ctx: ctx, override: dc, homeRealm: realm}}
	c, err := client.NewWithPassword(account, realm, password, config,
		client.DisablePAReqEncPARep(true), client.KKDCPClient(&http.Client{Transport: transport}))
	if err != nil {
		return nil, errors.New("could not create provisioning Kerberos client")
	}
	defer c.Destroy()
	request, err := messages.NewASReqForTGT(realm, config, c.Credentials().CName())
	if err != nil {
		return nil, errors.New("could not construct provisioning TGT request")
	}
	reply, err := c.ASExchange(realm, request, 0)
	if err != nil || ctx.Err() != nil || !validProvisioningASReply(reply, transport.hint, account, realm, kvno) {
		clear(reply.DecryptedEncPart.Key.KeyValue)
		return nil, errors.New("selected DC did not confirm the exact AES machine TGT and key version")
	}
	defer clear(reply.DecryptedEncPart.Key.KeyValue)
	etype, err := crypto.GetEtype(18)
	if err != nil {
		return nil, errors.New("AES256 derivation is unavailable")
	}
	if kvno > math.MaxInt32 {
		return nil, errors.New("confirmed KVNO exceeds 32-bit signed range")
	}
	key, _, err := c.Key(etype, int(kvno), transport.hint)
	if err != nil || key.KeyType != 18 || len(key.KeyValue) != 32 {
		clear(key.KeyValue)
		return nil, errors.New("confirmed AES key derivation failed")
	}
	defer clear(key.KeyValue)
	k := keytab.New()
	k.Entries = []keytab.Entry{{
		Principal: keytab.Principal{Realm: realm, Components: []string{account}, NameType: 1},
		Timestamp: time.Now().UTC(), KVNO: kvno, Key: key,
	}}
	body, err := k.Marshal()
	if err != nil {
		return body, fmt.Errorf("encode provisioning keytab: %w", err)
	}
	return body, nil
}
