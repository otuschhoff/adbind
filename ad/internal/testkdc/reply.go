// Package testkdc contains only private synthetic protocol fixtures, not a KDC service.
package testkdc

import (
	"errors"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"

	"github.com/otuschhoff/gokrb5/v8/crypto"
	"github.com/otuschhoff/gokrb5/v8/iana/flags"
	"github.com/otuschhoff/gokrb5/v8/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v8/iana/patype"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

func Reply(body []byte, clientKey, serviceKey types.EncryptionKey, lifetime time.Duration) ([]byte, error) {
	if len(body) == 0 {
		return nil, errors.New("empty synthetic KDC request")
	}
	replyKey, usage := clientKey, uint32(keyusage.AS_REP_ENCPART)
	var request messages.KDCReqBody
	cname := types.PrincipalName{NameType: 1, NameString: []string{"MACHINE$"}}
	as := body[0] == 0x6a
	if as {
		var req messages.ASReq
		if err := req.Unmarshal(body); err != nil {
			return nil, err
		}
		request, cname = req.ReqBody, req.ReqBody.CName
	} else {
		var req messages.TGSReq
		if err := req.Unmarshal(body); err != nil {
			return nil, err
		}
		request = req.ReqBody
		found := false
		for _, pa := range req.PAData {
			if pa.PADataType != patype.PA_TGS_REQ {
				continue
			}
			var ap messages.APReq
			if err := ap.Unmarshal(pa.PADataValue); err != nil {
				return nil, err
			}
			if err := ap.Ticket.Decrypt(serviceKey); err != nil {
				return nil, err
			}
			replyKey = ap.Ticket.DecryptedEncPart.Key
			if err := ap.DecryptAuthenticatorWithKeyUsage(replyKey, keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR); err != nil {
				return nil, err
			}
			cname = ap.Authenticator.CName
			usage = keyusage.TGS_REP_ENCPART_SESSION_KEY
			if len(ap.Authenticator.SubKey.KeyValue) > 0 {
				replyKey, usage = ap.Authenticator.SubKey, keyusage.TGS_REP_ENCPART_AUTHENTICATOR_SUB_KEY
			}
			found = true
		}
		if !found {
			return nil, errors.New("synthetic TGS request has no authenticator")
		}
	}
	now := time.Now().UTC()
	ticketFlags := types.NewKrbFlags()
	ticket, session, err := messages.NewTicketWithKey(cname, request.Realm, request.SName, request.Realm, ticketFlags, serviceKey, 1,
		now, now, now.Add(lifetime), now.Add(2*lifetime))
	if err != nil {
		return nil, err
	}
	part := messages.EncKDCRepPart{
		Key: session, Nonce: request.Nonce, Flags: ticketFlags,
		AuthTime: now, StartTime: now, EndTime: now.Add(lifetime), RenewTill: now.Add(2 * lifetime), SRealm: request.Realm, SName: request.SName,
	}
	if as {
		etype, err := crypto.GetEtype(replyKey.KeyType)
		if err != nil {
			return nil, err
		}
		checksum, err := etype.GetChecksumHash(replyKey.KeyValue, body, keyusage.KEY_USAGE_AS_REQ)
		if err != nil {
			return nil, err
		}
		value, err := asn1.Marshal(types.PAReqEncPARep{ChksumType: etype.GetHashID(), Chksum: checksum})
		if err != nil {
			return nil, err
		}
		types.SetFlag(&part.Flags, flags.EncPARep)
		part.EncPAData = types.PADataSequence{{PADataType: patype.PA_REQ_ENC_PA_REP, PADataValue: value}}
	}
	encoded, err := part.Marshal()
	if err != nil {
		return nil, err
	}
	encrypted, err := crypto.GetEncryptedData(encoded, replyKey, usage, 1)
	if err != nil {
		return nil, err
	}
	fields := messages.KDCRepFields{PVNO: 5, CName: cname, CRealm: request.Realm, Ticket: ticket, EncPart: encrypted}
	if as {
		fields.MsgType = 11
		rep := messages.ASRep{KDCRepFields: fields}
		return rep.Marshal()
	}
	fields.MsgType = 13
	rep := messages.TGSRep{KDCRepFields: fields}
	return rep.Marshal()
}
