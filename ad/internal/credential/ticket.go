package credential

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

// ContextKDCURL directs vendor requests through the operation-owned transport.
const ContextKDCURL = "https://operation.invalid/KdcProxy"

// ServiceTicket selects a ticket and returns an owned copy of its session key.
func ServiceTicket(ctx context.Context, lease *Lease, spn string) (messages.Ticket, types.EncryptionKey, bool, error) {
	return ServiceTicketObserved(ctx, lease, spn, nil)
}

// ServiceTicketObserved also reports whether selection used a cached ticket.
func ServiceTicketObserved(ctx context.Context, lease *Lease, spn string, observeCache func(bool)) (messages.Ticket, types.EncryptionKey, bool, error) {
	ticket, key, cached, _, err := serviceTicket(ctx, lease, spn, observeCache, false, nil)
	return ticket, key, cached, err
}

// ServiceTicketWithDetails captures validity under the same serialized operation
// that selects the ticket/key. Diagnostic limitations never fail authentication.
func ServiceTicketWithDetails(ctx context.Context, lease *Lease, spn string) (messages.Ticket, types.EncryptionKey, bool, ServiceTicketDetails, error) {
	return serviceTicket(ctx, lease, spn, nil, true, nil)
}

func serviceTicket(ctx context.Context, lease *Lease, spn string, observeCache func(bool), details bool, file *fileTicketOperation) (messages.Ticket, types.EncryptionKey, bool, ServiceTicketDetails, error) {
	request, explicitRealm := SplitSPNRealm(spn)
	if request == "" || len(spn) > 1024 {
		return messages.Ticket{}, types.EncryptionKey{}, false, ServiceTicketDetails{}, errors.New("invalid service principal name")
	}
	var ticket messages.Ticket
	var key types.EncryptionKey
	var cached bool
	var metadata ServiceTicketDetails
	err := lease.Use(ctx, func(value *client.Client) error {
		routingRealm := realmForSPN(value, spn)
		identity := request + "@" + routingRealm
		const maxReservedSPNs = 64
		if err := lease.ReserveSPN(identity, maxReservedSPNs); err != nil {
			return err
		}
		EnsureRealmKDCs(value.Config(), routingRealm, []string{ContextKDCURL}, true)
		setExplicitRealm(value.Config(), request, explicitRealm)
		var lookupErr error
		if file != nil {
			ticket, key, cached, metadata, lookupErr = file.selectTicket(value, lease.entry.control, request, routingRealm, explicitRealm)
		} else {
			ticket, key, cached, lookupErr = selectServiceTicket(value, lease.entry.control, request, routingRealm, explicitRealm, observeCache)
		}
		if lookupErr != nil {
			return lookupErr
		}
		if file != nil && cached {
			defer clear(key.KeyValue)
		}
		ticket, key, metadata, lookupErr = copySelectedTicket(value, ticket, key, metadata, details)
		return lookupErr
	})
	if err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, false, ServiceTicketDetails{}, err
	}
	return ticket, key, cached, metadata, nil
}

func copySelectedTicket(value *client.Client, ticket messages.Ticket, key types.EncryptionKey, metadata ServiceTicketDetails,
	details bool,
) (messages.Ticket, types.EncryptionKey, ServiceTicketDetails, error) {
	encoded, err := ticket.Marshal()
	if err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, ServiceTicketDetails{}, errors.New("invalid Kerberos service ticket")
	}
	var copied messages.Ticket
	if err := copied.Unmarshal(encoded); err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, ServiceTicketDetails{}, errors.New("invalid Kerberos service ticket")
	}
	if details && !metadata.Available {
		metadata = selectedTicketDetails(value, encoded, key)
	}
	return copied, copyTicketKey(key), metadata, nil
}

func selectServiceTicket(value *client.Client, control *Control, request, routingRealm, explicitRealm string, observeCache func(bool)) (messages.Ticket, types.EncryptionKey, bool, error) {
	ticket, key, cached, err := cachedServiceTicket(value, control, request, routingRealm)
	if err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, false, err
	}
	if cached && explicitRealm != "" && !strings.EqualFold(ticket.Realm, explicitRealm) {
		return messages.Ticket{}, types.EncryptionKey{}, false, errors.New("cached Kerberos ticket realm mismatch")
	}
	if observeCache != nil {
		observeCache(cached)
	}
	if cached {
		return ticket, key, true, nil
	}
	ticket, key, err = fetchServiceTicket(value, control, request, explicitRealm)
	return ticket, key, false, err
}

func setExplicitRealm(cfg *krbconfig.Config, request, realm string) {
	if realm == "" {
		return
	}
	if cfg.DomainRealm == nil {
		cfg.DomainRealm = make(krbconfig.DomainRealm)
	}
	parts := strings.Split(request, "/")
	if len(parts) > 1 {
		cfg.DomainRealm[strings.ToLower(parts[1])] = realm
	}
}

func cachedServiceTicket(value *client.Client, control *Control, request, realm string) (messages.Ticket, types.EncryptionKey, bool, error) {
	// External cache validity follows the KDC clock rather than wall time.
	if control != nil && control.Snapshot != nil {
		now := time.Now().Add(value.KDCTimeOffset())
		for _, entry := range control.Snapshot.GetEntries() {
			if entry.Server.PrincipalName.PrincipalNameString() != request ||
				!strings.EqualFold(entry.Server.Realm, realm) ||
				now.Before(entry.StartTime) || !now.Before(entry.EndTime) {
				continue
			}
			var ticket messages.Ticket
			if err := ticket.Unmarshal(entry.Ticket); err != nil {
				return messages.Ticket{}, types.EncryptionKey{}, false, errors.New("invalid external service ticket")
			}
			return ticket, entry.Key, true, nil
		}
	}
	ticket, key, found := value.GetCachedTicket(request)
	return ticket, key, found, nil
}

func fetchServiceTicket(value *client.Client, control *Control, request, realm string) (messages.Ticket, types.EncryptionKey, error) {
	ticket, key, err := value.GetServiceTicket(request)
	if err != nil {
		if control != nil {
			err = transportError(err, control.Transport)
		}
		return messages.Ticket{}, types.EncryptionKey{}, err
	}
	if realm != "" && !strings.EqualFold(ticket.Realm, realm) {
		return messages.Ticket{}, types.EncryptionKey{}, errors.New("kerberos ticket realm mismatch")
	}
	return ticket, key, nil
}

// SplitSPNRealm trims the request and uppercases its explicit realm, if present.
func SplitSPNRealm(spn string) (string, string) {
	spn = strings.TrimSpace(spn)
	if index := strings.LastIndex(spn, "@"); index >= 0 {
		return strings.TrimSpace(spn[:index]), strings.ToUpper(strings.TrimSpace(spn[index+1:]))
	}
	return spn, ""
}

func realmForSPN(value *client.Client, spn string) string {
	if _, realm := SplitSPNRealm(spn); realm != "" {
		return realm
	}
	if value != nil && value.Config() != nil {
		return strings.ToUpper(value.Config().LibDefaults.DefaultRealm)
	}
	return ""
}

// EnsureRealmKDCs sets or extends the address list for a configured realm.
func EnsureRealmKDCs(cfg *krbconfig.Config, realm string, kdcs []string, replace bool) {
	if cfg == nil || realm == "" || len(kdcs) == 0 {
		return
	}
	upper := strings.ToUpper(realm)
	for index := range cfg.Realms {
		if !strings.EqualFold(cfg.Realms[index].Realm, upper) {
			continue
		}
		if replace {
			cfg.Realms[index].KDC = append([]string(nil), kdcs...)
			return
		}
		for _, kdc := range kdcs {
			if !slices.Contains(cfg.Realms[index].KDC, kdc) {
				cfg.Realms[index].KDC = append(cfg.Realms[index].KDC, kdc)
			}
		}
		return
	}
	cfg.Realms = append(cfg.Realms, krbconfig.Realm{Realm: upper, KDC: append([]string(nil), kdcs...)})
}
