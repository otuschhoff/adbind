// Package kdctest supplies synthetic replies for offline application tests, not a KDC service.
package kdctest

import (
	"errors"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"

	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana/flags"
	"github.com/otuschhoff/gokrb5/v9/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v9/iana/patype"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

// Reply builds a synthetic response for offline exchange tests, not a KDC service.
func Reply(body []byte, clientKey, serviceKey types.EncryptionKey, lifetime time.Duration) ([]byte, error) {
	if len(body) == 0 {
		return nil, errors.New("empty synthetic KDC request")
	}
	as := body[0] == 0x6a
	request, material, err := replyInputs(body, clientKey, serviceKey, as)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	ticketFlags := types.NewKrbFlags()
	end, renew := now.Add(lifetime), now.Add(2*lifetime)
	ticket, session, err := messages.NewTicketWithKey(
		material.client,
		request.Realm,
		request.SName,
		request.Realm,
		ticketFlags,
		serviceKey,
		1,
		now,
		now,
		end,
		renew,
	)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the fixture's original ticket construction error.
	}
	part := messages.EncKDCRepPart{
		Key: session, Nonce: request.Nonce, Flags: ticketFlags,
		AuthTime: now, StartTime: now, EndTime: end, RenewTill: renew, SRealm: request.Realm, SName: request.SName,
	}
	if as {
		if proofErr := addASProof(&part, body, material.key); proofErr != nil {
			return nil, proofErr
		}
	}
	encoded, err := part.Marshal()
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the fixture's original encoding error.
	}
	encrypted, err := crypto.GetEncryptedData(
		encoded,
		material.key,
		material.usage,
		1,
	)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the fixture's original encryption error.
	}
	fields := messages.KDCRepFields{PVNO: 5, CName: material.client, CRealm: request.Realm, Ticket: ticket, EncPart: encrypted}
	if as {
		fields.MsgType = 11
		rep := messages.ASRep{KDCRepFields: fields}
		return rep.Marshal() //nolint:wrapcheck // Preserve the fixture's original AS reply encoding error.
	}
	fields.MsgType = 13
	rep := messages.TGSRep{KDCRepFields: fields}
	return rep.Marshal() //nolint:wrapcheck // Preserve the fixture's original TGS reply encoding error.
}

type replyMaterial struct {
	client types.PrincipalName
	key    types.EncryptionKey
	usage  uint32
}

func replyInputs(body []byte, clientKey, serviceKey types.EncryptionKey, as bool) (messages.KDCReqBody, replyMaterial, error) {
	if as {
		var req messages.ASReq
		if err := req.Unmarshal(body); err != nil {
			return messages.KDCReqBody{}, replyMaterial{}, err //nolint:wrapcheck // Preserve the original AS request decode error.
		}
		return req.ReqBody, replyMaterial{client: req.ReqBody.CName, key: clientKey, usage: keyusage.AS_REP_ENCPART}, nil
	}
	var req messages.TGSReq
	if err := req.Unmarshal(body); err != nil {
		return messages.KDCReqBody{}, replyMaterial{}, err //nolint:wrapcheck // Preserve the original TGS request decode error.
	}
	var material replyMaterial
	var found bool
	for _, pa := range req.PAData {
		if pa.PADataType != patype.PA_TGS_REQ {
			continue
		}
		var err error
		material, err = tgsReplyMaterial(pa.PADataValue, serviceKey)
		if err != nil {
			return messages.KDCReqBody{}, replyMaterial{}, err
		}
		found = true
	}
	if !found {
		return messages.KDCReqBody{}, replyMaterial{}, errors.New("synthetic TGS request has no authenticator")
	}
	return req.ReqBody, material, nil
}

func tgsReplyMaterial(body []byte, serviceKey types.EncryptionKey) (replyMaterial, error) {
	var ap messages.APReq
	if err := ap.Unmarshal(body); err != nil {
		return replyMaterial{}, err //nolint:wrapcheck // Preserve the original AP request decode error.
	}
	if err := ap.Ticket.Decrypt(serviceKey); err != nil {
		return replyMaterial{}, err //nolint:wrapcheck // Preserve the original ticket decryption error.
	}
	key := ap.Ticket.DecryptedEncPart.Key
	if err := ap.DecryptAuthenticatorWithKeyUsage(key, keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR); err != nil {
		return replyMaterial{}, err //nolint:wrapcheck // Preserve the original authenticator decryption error.
	}
	material := replyMaterial{client: ap.Authenticator.CName, key: key, usage: keyusage.TGS_REP_ENCPART_SESSION_KEY}
	if len(ap.Authenticator.SubKey.KeyValue) > 0 {
		material.key = ap.Authenticator.SubKey
		material.usage = keyusage.TGS_REP_ENCPART_AUTHENTICATOR_SUB_KEY
	}
	return material, nil
}

func addASProof(part *messages.EncKDCRepPart, body []byte, key types.EncryptionKey) error {
	etype, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		return err //nolint:wrapcheck // Preserve the original encryption type error.
	}
	checksum, err := etype.GetChecksumHash(key.KeyValue, body, keyusage.KEY_USAGE_AS_REQ)
	if err != nil {
		return err //nolint:wrapcheck // Preserve the original checksum error.
	}
	value, err := asn1.Marshal(types.PAReqEncPARep{ChksumType: etype.GetHashID(), Chksum: checksum})
	if err != nil {
		return err //nolint:wrapcheck // Preserve the original checksum encoding error.
	}
	types.SetFlag(&part.Flags, flags.EncPARep)
	part.EncPAData = types.PADataSequence{{PADataType: patype.PA_REQ_ENC_PA_REP, PADataValue: value}}
	return nil
}
