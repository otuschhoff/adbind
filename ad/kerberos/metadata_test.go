package kerberos

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/credential"
	"github.com/otuschhoff/adbind/ad/internal/sspi"
	"github.com/otuschhoff/adbind/ad/internal/testkdc"
	"github.com/otuschhoff/gokrb5/v9/crypto"
	krbgssapi "github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v9/iana/patype"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/spnego"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func metadataPeerReply(body []byte, clientKey, serviceKey types.EncryptionKey) ([]byte, error) {
	reply, err := testkdc.Reply(body, clientKey, serviceKey, time.Hour)
	if err != nil || body[0] == 0x6a {
		return reply, err
	}
	var response messages.TGSRep
	if err = response.Unmarshal(reply); err != nil {
		return nil, err
	}
	plain, err := crypto.DecryptEncPart(response.Ticket.EncPart, serviceKey, keyusage.KDC_REP_TICKET)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	// Real AES128 ticket encryption enclosing the original AES256 session key.
	outer := types.EncryptionKey{KeyType: 17, KeyValue: bytes.Repeat([]byte{31}, 16)}
	response.Ticket.EncPart, err = crypto.GetEncryptedData(plain, outer, keyusage.KDC_REP_TICKET, 1)
	if err != nil {
		return nil, err
	}
	return response.Marshal()
}

func metadataPeerOmittedStartReply(body []byte, clientKey, serviceKey types.EncryptionKey) ([]byte, error) {
	reply, err := metadataPeerReply(body, clientKey, serviceKey)
	if err != nil || body[0] == 0x6a {
		return reply, err
	}
	var request messages.TGSReq
	if err = request.Unmarshal(body); err != nil {
		return nil, err
	}
	var replyKey types.EncryptionKey
	usage := uint32(keyusage.TGS_REP_ENCPART_SESSION_KEY)
	for _, pa := range request.PAData {
		if pa.PADataType != patype.PA_TGS_REQ {
			continue
		}
		var ap messages.APReq
		if err = ap.Unmarshal(pa.PADataValue); err != nil {
			return nil, err
		}
		if err = ap.Ticket.Decrypt(serviceKey); err != nil {
			return nil, err
		}
		replyKey = ap.Ticket.DecryptedEncPart.Key
		if err = ap.DecryptAuthenticatorWithKeyUsage(replyKey, keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR); err != nil {
			return nil, err
		}
		if len(ap.Authenticator.SubKey.KeyValue) != 0 {
			replyKey, usage = ap.Authenticator.SubKey, keyusage.TGS_REP_ENCPART_AUTHENTICATOR_SUB_KEY
		}
	}
	var response messages.TGSRep
	if err = response.Unmarshal(reply); err != nil {
		return nil, err
	}
	plain, err := crypto.DecryptEncPart(response.EncPart, replyKey, usage)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	var part messages.EncKDCRepPart
	if err = part.Unmarshal(plain); err != nil {
		return nil, err
	}
	part.StartTime = time.Time{}
	encoded, err := part.Marshal()
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	response.EncPart, err = crypto.GetEncryptedData(encoded, replyKey, usage, 1)
	if err != nil {
		return nil, err
	}
	return response.Marshal()
}

func TestMetadataKDCOmittedStartUsesAuthenticationTime(t *testing.T) {
	peer := &fixture{reply: metadataPeerOmittedStartReply}
	owner, _ := fixtureOwner(t, nil, peer)
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	acquired := peer.requests.Load()
	ticket, err := lease.ServiceTicket(t.Context(), "smtp/relay.example.test")
	if err != nil {
		t.Fatal(err)
	}
	metadata := ticket.Metadata()
	if peer.requests.Load() != acquired+1 {
		t.Fatal("new-ticket metadata added KDC requests", peer.requests.Load(), acquired)
	}
	if !metadata.AuthTime.Available || !metadata.ValidFrom.Available || metadata.ValidFrom.Value != metadata.AuthTime.Value ||
		metadata.ValidFrom.Provenance != MetadataNormalizedStart || metadata.StartTime.Available ||
		metadata.StartTime.Reason != MetadataNotRetained {
		t.Fatal("omitted KDC start did not use actual authentication time", metadata)
	}
	before := peer.requests.Load()
	cached, err := lease.ServiceTicket(t.Context(), ticket.Service)
	if err != nil || cached.Metadata() != metadata || peer.requests.Load() != before {
		t.Fatal("omitted-start metadata changed or performed new KDC work", err)
	}
}

func negotiateMetadataContext(t *testing.T, security SecurityContext, service string, outer types.EncryptionKey) messages.EncTicketPart {
	t.Helper()
	input, more, err := security.InitSecContext(service, nil)
	if err != nil || !more {
		t.Fatal("AP-REQ", err)
	}
	defer clear(input)
	var request spnego.KRB5Token
	if err = request.Unmarshal(input); err != nil || !request.IsAPReq() {
		t.Fatal("synthetic acceptor AP-REQ", err)
	}
	if err = request.APReq.Ticket.Decrypt(outer); err != nil {
		t.Fatal(err)
	}
	ticket := request.APReq.Ticket.DecryptedEncPart
	if err = request.APReq.DecryptAuthenticator(ticket.Key); err != nil {
		t.Fatal(err)
	}
	acceptor := types.EncryptionKey{KeyType: 17, KeyValue: bytes.Repeat([]byte{77}, 16)}
	reply, err := messages.NewAPRepFromAuthenticator(request.APReq.Authenticator, ticket.Key, acceptor, 23)
	if err != nil {
		t.Fatal(err)
	}
	replyToken := spnego.NewKRB5TokenAPREP(reply, false)
	encoded, err := replyToken.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	if _, more, err = security.InitSecContext(service, encoded); err != nil || more {
		t.Fatal("AP-REP", err)
	}
	kind, err := crypto.GetEtype(acceptor.KeyType)
	if err != nil {
		t.Fatal(err)
	}
	checksumBytes := kind.GetHMACBitLength() / 8
	offer := krbgssapi.WrapToken{Flags: 5, SndSeqNum: 23, Payload: []byte{1, 0, 0, 0}}
	if checksumBytes >= 0 && checksumBytes <= math.MaxUint16 {
		offer.EC = uint16(checksumBytes)
	} else {
		t.Fatal("checksum length does not fit in wrap token", checksumBytes)
	}
	if err = offer.SetCheckSum(acceptor, keyusage.GSSAPI_ACCEPTOR_SEAL); err != nil {
		t.Fatal(err)
	}
	token, err := offer.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token)
	output, err := security.NegotiateSaslAuth(token, "")
	clear(output)
	if err != nil {
		t.Fatal("SASL negotiation", err)
	}
	return ticket
}

func TestMetadataSoftwareSourcesSelectedTicketAndNegotiation(t *testing.T) {
	for _, source := range []Source{SourceKeytab, SourcePassword} {
		t.Run(string(source), func(t *testing.T) {
			var owner *Credentials
			var peer *fixture
			outer := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{19}, 32)}
			if source == SourcePassword {
				owner, peer = passwordFixture(t)
			} else {
				peer = &fixture{reply: metadataPeerReply}
				owner, _ = fixtureOwner(t, nil, peer)
				outer = types.EncryptionKey{KeyType: 17, KeyValue: bytes.Repeat([]byte{31}, 16)}
			}
			lease, err := owner.Acquire(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Release()
			ticket, err := lease.ServiceTicket(t.Context(), "smtp/relay.example.test")
			if err != nil {
				t.Fatal(err)
			}
			metadata := ticket.Metadata()
			if metadata.Service.Value != "smtp/relay.example.test" || metadata.Realm.Value != "EXAMPLE.TEST" ||
				metadata.TicketEncryption.ID.Value != outer.KeyType || metadata.SessionKey.ID.Value != 18 ||
				!metadata.TicketEncryption.Name.Available || !metadata.SessionKey.Name.Available ||
				metadata.SessionKey.NominalKeyBits.Value != 256 || !metadata.AuthTime.Available ||
				!metadata.ValidFrom.Available || !metadata.EndTime.Available || !metadata.RenewUntil.Available ||
				!ticket.Expires.Equal(metadata.EndTime.Value) {
				t.Fatal("selected service metadata", metadata)
			}
			before := peer.requests.Load()
			security, err := lease.NewSecurityContext(t.Context(), "smtp/relay.example.test")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = security.DeleteSecContext() }()
			if got := SecurityContextTicketMetadata(security); got != metadata {
				t.Fatal("context selected different metadata", got, metadata)
			}
			stop := make(chan struct{})
			var readers sync.WaitGroup
			defer func() {
				close(stop)
				readers.Wait()
			}()
			for range 8 {
				readers.Go(func() {
					for {
						select {
						case <-stop:
							return
						default:
							got := SecurityContextTicketMetadata(security)
							if got != metadata {
								t.Error("concurrent metadata changed", got)
								return
							}
							got.SessionKey.ID.Value = 999
						}
					}
				})
			}
			actual := negotiateMetadataContext(t, security, ticket.Service, outer)
			defer clear(actual.Key.KeyValue)
			if !metadata.AuthTime.Value.Equal(actual.AuthTime) || !metadata.ValidFrom.Value.Equal(actual.StartTime) ||
				!metadata.EndTime.Value.Equal(actual.EndTime) || !metadata.RenewUntil.Value.Equal(actual.RenewTill) {
				t.Fatal("metadata did not describe AP-REQ ticket", metadata, actual.AuthTime, actual.StartTime, actual.EndTime)
			}
			// AES128 acceptor subkey must not overwrite the ticket's AES256 key.
			if got := SecurityContextTicketMetadata(security); got != metadata {
				t.Fatal("metadata changed after negotiation", got)
			}
			if cached, err := lease.ServiceTicket(t.Context(), ticket.Service); err != nil || cached.Metadata() != metadata || peer.requests.Load() != before {
				t.Fatal("metadata caused additional wire work", cached.Metadata(), err, peer.requests.Load(), before)
			}
			if err := security.DeleteSecContext(); err != nil || SecurityContextTicketMetadata(security) != metadata {
				t.Fatal("cleanup changed nonsecret snapshot", err)
			}
		})
	}
}

func TestMetadataFILECacheValidityReplacementAndSPNIsolation(t *testing.T) {
	options, peer, snapshot := externalFixture(t)
	auth := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	for _, entry := range snapshot.GetEntries() {
		if entry.Server.PrincipalName.NameString[0] == "ldap" {
			entry.AuthTime, entry.StartTime, entry.EndTime, entry.RenewTill = auth, time.Time{}, auth.Add(2*time.Hour), time.Time{}
		}
	}
	expected := writeExternal(t, options.CCache, snapshot)
	before := peer.requests.Load()
	owner := sourceOwner(t, options)
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	ticket, err := lease.ServiceTicket(t.Context(), "ldap/dc.example.test")
	if err != nil {
		t.Fatal(err)
	}
	metadata := ticket.Metadata()
	if !metadata.AuthTime.Value.Equal(auth) || metadata.StartTime.Available || metadata.StartTime.Reason != MetadataNotPresent ||
		metadata.ValidFrom.Provenance != MetadataAuthTime || !metadata.ValidFrom.Value.Equal(auth) ||
		metadata.RenewUntil.Available || metadata.RenewUntil.Reason != MetadataNotPresent {
		t.Fatal("omitted FILE cache times", metadata)
	}
	security, err := lease.NewSecurityContext(t.Context(), ticket.Service)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = security.DeleteSecContext() }()
	if SecurityContextTicketMetadata(security) != metadata || peer.requests.Load() != before {
		t.Fatal("cached metadata/context performed wire work")
	}
	smtp, err := lease.NewSecurityContext(t.Context(), "smtp/relay.example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = smtp.DeleteSecContext() }()
	if SecurityContextTicketMetadata(smtp).Service.Value != "smtp/relay.example.test" ||
		SecurityContextTicketMetadata(security) != metadata || peer.requests.Load() != before+1 {
		t.Fatal("different SPNs cross-talk or unexpected exchanges")
	}
	actual, err := os.ReadFile(options.CCache)
	if err != nil || !bytes.Equal(actual, expected) {
		t.Fatal("metadata wrote borrowed cache", err)
	}
	for _, entry := range snapshot.GetEntries() {
		if entry.Server.PrincipalName.NameString[0] == "ldap" {
			entry.StartTime = auth.Add(time.Minute)
		}
	}
	expected = writeExternal(t, options.CCache, snapshot)
	fresh, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Release()
	replacement, err := fresh.NewSecurityContext(t.Context(), ticket.Service)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = replacement.DeleteSecContext() }()
	newMetadata := SecurityContextTicketMetadata(replacement)
	if SecurityContextTicketMetadata(security) != metadata || !newMetadata.StartTime.Available ||
		!newMetadata.StartTime.Value.Equal(auth.Add(time.Minute)) || newMetadata.StartTime.Provenance != MetadataCredential {
		t.Fatal("credential replacement changed retained metadata", newMetadata)
	}
	actual, err = os.ReadFile(options.CCache)
	if err != nil || !bytes.Equal(actual, expected) || peer.requests.Load() != before+1 {
		t.Fatal("replacement metadata performed file writes or additional requests", err)
	}
}

func TestMetadataAvailabilityNormalizationAndOpaqueSurface(t *testing.T) {
	auth := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	ticket := messages.Ticket{Realm: "EXAMPLE.TEST", SName: types.NewPrincipalName(2, "smtp/relay.example.test"), EncPart: types.EncryptedData{EType: 17}}
	key := types.EncryptionKey{KeyType: 18, KeyValue: []byte("synthetic secret key bytes")}
	details := credential.ServiceTicketDetails{Available: true, AuthTime: auth, StartTime: auth, EndTime: auth.Add(time.Hour)}
	metadata := softwareTicketMetadata(ticket, key, details)
	if metadata.StartTime.Available || metadata.StartTime.Reason != MetadataNotRetained ||
		metadata.ValidFrom.Provenance != MetadataNormalizedStart || metadata.ValidFrom.Value != auth {
		t.Fatal("normalized KDC start field presence was invented", metadata)
	}
	missing := softwareTicketMetadata(ticket, key, credential.ServiceTicketDetails{})
	if missing.EndTime.Available || missing.EndTime.Reason != MetadataNotRetained || !missing.SessionKey.ID.Available {
		t.Fatal("optional metadata loss prevented remaining evidence", missing)
	}
	unknown := enctypeMetadata(98765, MetadataTicket)
	if !unknown.ID.Available || unknown.Name.Available || unknown.Name.Reason != MetadataUnknownEnctype ||
		unknown.NominalKeyBits.Available || unknown.NominalKeyBits.Reason != MetadataUnknownEnctype {
		t.Fatal("unknown enctype fabricated a name or key size", unknown)
	}
	body, err := json.Marshal(metadata)
	if err != nil || bytes.Contains(body, key.KeyValue) {
		t.Fatal("metadata exposed secret", err)
	}
	var check func(reflect.Type)
	check = func(kind reflect.Type) {
		if kind == reflect.TypeFor[time.Time]() {
			return
		}
		if kind.Kind() == reflect.Struct {
			for i := range kind.NumField() {
				check(kind.Field(i).Type)
			}
		} else if kind.Kind() == reflect.Pointer || kind.Kind() == reflect.Slice || kind.Kind() == reflect.Map || kind.Kind() == reflect.Interface {
			t.Fatal("metadata retained mutable/opaque state", kind)
		}
	}
	check(reflect.TypeFor[TicketMetadata]())
	if (Ticket{}).Metadata().Service.Reason != MetadataNotProvided ||
		SecurityContextTicketMetadata(nil).Service.Reason != MetadataNoContext {
		t.Fatal("zero/external metadata did not identify unavailability")
	}
	unsupported := &metadataUnsupportedContext{}
	if SecurityContextTicketMetadata(unsupported).Service.Reason != MetadataUnsupported {
		t.Fatal("external context requires new mandatory methods")
	}
}

type metadataUnsupportedContext struct{ SecurityContext }

func TestMetadataSSPIContextEvidenceIsNotTicketEvidence(t *testing.T) {
	for _, server := range []string{"smtp/relay.example.test", "smtp/relay.example.test@EXAMPLE.TEST"} {
		proof := sspi.Metadata{
			Established: true, Server: server, Starts: time.Now().Add(-time.Minute), Expires: time.Now().Add(time.Hour),
			Algorithm: 0x6610, KeyBits: 256, EncryptionName: "AES",
		}
		metadata := nativeTicketMetadata(proof)
		if !metadata.Service.Available || metadata.Service.Value != "smtp/relay.example.test" ||
			metadata.Realm.Available != strings.Contains(server, "@") ||
			metadata.TicketEncryption.ID.Available || metadata.SessionKey.ID.Available ||
			metadata.EndTime.Available || metadata.AuthTime.Available || metadata.ValidFrom.Available ||
			metadata.StartTime.Available || metadata.RenewUntil.Available ||
			metadata.EndTime.Reason != MetadataOSUnavailable || metadata.SessionKey.ID.Reason != MetadataOSUnavailable ||
			!metadata.Context.Expires.Available || metadata.Context.Expires.Value != proof.Expires.UTC() ||
			metadata.Context.KeyBits.Value != 256 || metadata.Context.AlgorithmID.Value != 0x6610 {
			t.Fatal("SSPI context evidence became service-ticket evidence", metadata)
		}
		proof.Expires = proof.Expires.Add(time.Hour)
		if metadata.Context.Expires.Value.Equal(proof.Expires) {
			t.Fatal("SSPI snapshot was not a value")
		}
	}
	if metadata := nativeTicketMetadata(sspi.Metadata{}); metadata.Service.Available ||
		metadata.Service.Reason != MetadataNotEstablished || metadata.Context.Expires.Available {
		t.Fatal("unestablished context fabricated evidence", metadata)
	}
}
