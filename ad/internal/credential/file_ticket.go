package credential

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana/flags"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

type fileTicketOperation struct {
	ctx       context.Context
	load      func(context.Context, credentials.Principal) (*credentials.CCache, error)
	writeBack bool
	export    *credentials.CCache
	warning   error
}

// ServiceTicketFromFile checks memory and the live FILE snapshot before vendor
// acquisition (whose own cache probe can renew tickets over the network).
// The optional export is owned by the caller and contains only the selected TGS.
func ServiceTicketFromFile(ctx context.Context, lease *Lease, spn string,
	load func(context.Context, credentials.Principal) (*credentials.CCache, error), writeBack bool,
) (messages.Ticket, types.EncryptionKey, bool, ServiceTicketDetails, *credentials.CCache, error, error) {
	op := &fileTicketOperation{ctx: ctx, load: load, writeBack: writeBack}
	ticket, key, cached, details, err := serviceTicket(ctx, lease, spn, nil, true, op)
	return ticket, key, cached, details, op.export, op.warning, err
}

func samePrincipal(a, b credentials.Principal) bool {
	return a.Realm == b.Realm && slices.Equal(a.PrincipalName.NameString, b.PrincipalName.NameString)
}

// UsableFileTicket checks the record and the encoded ticket against each other.
func UsableFileTicket(entry *credentials.Credential, now time.Time) (messages.Ticket, bool) {
	var ticket messages.Ticket
	enctype, err := crypto.GetEtype(entry.Key.KeyType)
	if err != nil || len(entry.Key.KeyValue) != enctype.GetKeyByteSize() ||
		entry.IsSKey || types.IsFlagSet(&entry.TicketFlags, flags.Invalid) {
		return ticket, false
	}
	start := entry.StartTime
	if start.IsZero() || start.Unix() == 0 {
		start = entry.AuthTime
	}
	if now.Before(start) || !now.Before(entry.EndTime) || ticket.Unmarshal(bytes.Clone(entry.Ticket)) != nil {
		return ticket, false
	}
	return ticket, samePrincipal(entry.Server, credentials.Principal{Realm: ticket.Realm, PrincipalName: ticket.SName})
}

func findFileTicket(cache *credentials.CCache, primary, server credentials.Principal, now time.Time) (messages.Ticket, *credentials.Credential) {
	var selected messages.Ticket
	var best *credentials.Credential
	if cache != nil {
		for _, entry := range cache.Credentials {
			if entry == nil || !samePrincipal(entry.Client, primary) || !samePrincipal(entry.Server, server) {
				continue
			}
			if ticket, ok := UsableFileTicket(entry, now); ok && (best == nil || entry.EndTime.After(best.EndTime)) {
				selected, best = ticket, entry
			}
		}
	}
	return selected, best
}

func (op *fileTicketOperation) selectTicket(value *client.Client, control *Control, request, realm, explicitRealm string) (
	messages.Ticket, types.EncryptionKey, bool, ServiceTicketDetails, error,
) {
	creds := value.Credentials()
	primary := credentials.Principal{Realm: creds.Domain(), PrincipalName: creds.CName()}
	server := credentials.Principal{Realm: realm, PrincipalName: types.PrincipalName{NameString: strings.Split(request, "/")}}
	memory, _ := value.CCache()
	defer EraseCredentialExport(memory)
	if ticket, entry := findFileTicket(memory, primary, server, time.Now().Add(value.KDCTimeOffset())); entry != nil {
		return ticket, copyTicketKey(entry.Key), true, fileTicketDetails(entry), nil
	}
	disk, err := op.load(op.ctx, primary)
	defer EraseCredentialExport(disk)
	op.warning = err
	if ctxErr := op.ctx.Err(); ctxErr != nil {
		return messages.Ticket{}, types.EncryptionKey{}, false, ServiceTicketDetails{}, ctxErr //nolint:wrapcheck // Preserve the context error.
	}
	if disk != nil {
		offset, _ := disk.KDCTimeOffset()
		if ticket, entry := findFileTicket(disk, primary, server, time.Now().Add(offset)); entry != nil {
			return ticket, copyTicketKey(entry.Key), true, fileTicketDetails(entry), nil
		}
	}
	ticket, key, err := fetchServiceTicket(value, control, request, explicitRealm)
	if err != nil || !op.writeBack {
		return ticket, key, false, ServiceTicketDetails{}, err
	}
	var details ServiceTicketDetails
	op.export, details = exportSelectedTGS(value, primary, ticket, key)
	if op.export == nil {
		op.warning = errors.Join(op.warning, errFileTicketExport)
	}
	return ticket, key, false, details, nil
}

var errFileTicketExport = errors.New("kerberos service ticket export unavailable")

func copyTicketKey(key types.EncryptionKey) types.EncryptionKey {
	key.KeyValue = bytes.Clone(key.KeyValue)
	return key
}

func exportSelectedTGS(value *client.Client, primary credentials.Principal, ticket messages.Ticket, key types.EncryptionKey) (*credentials.CCache, ServiceTicketDetails) {
	if len(ticket.SName.NameString) == 0 || ticket.SName.NameString[0] == "krbtgt" {
		return nil, ServiceTicketDetails{}
	}
	encoded, err := ticket.Marshal()
	if err != nil {
		return nil, ServiceTicketDetails{}
	}
	defer clear(encoded)
	export, err := value.CCache()
	if err != nil {
		return nil, ServiceTicketDetails{}
	}
	server := credentials.Principal{Realm: ticket.Realm, PrincipalName: ticket.SName}
	for i, entry := range export.Credentials {
		if samePrincipal(entry.Client, primary) && samePrincipal(entry.Server, server) &&
			entry.Key.KeyType == key.KeyType && bytes.Equal(entry.Key.KeyValue, key.KeyValue) && bytes.Equal(entry.Ticket, encoded) {
			before, after := *export, *export
			before.Credentials, after.Credentials = export.Credentials[:i], export.Credentials[i+1:]
			EraseCredentialExport(&before)
			EraseCredentialExport(&after)
			export.Credentials = []*credentials.Credential{entry}
			return export, fileTicketDetails(entry)
		}
	}
	EraseCredentialExport(export)
	return nil, ServiceTicketDetails{}
}

func fileTicketDetails(entry *credentials.Credential) ServiceTicketDetails {
	return ServiceTicketDetails{
		Available: true, AuthTime: entry.AuthTime.UTC(), StartTime: entry.StartTime.UTC(),
		EndTime: entry.EndTime.UTC(), RenewUntil: entry.RenewTill.UTC(),
	}
}
