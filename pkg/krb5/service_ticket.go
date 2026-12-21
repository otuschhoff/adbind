package krb5

import (
	"bytes"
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

const maxReservedSPNsPerLease = 64

// selectLeasedTicket keeps ticket selection, routing and key copies under the daemon lease.
func selectLeasedTicket(ctx context.Context, lease *ClientLease, spn string, observeCache func(bool)) (messages.Ticket, types.EncryptionKey, bool, error) {
	if lease == nil || lease.entry == nil {
		return messages.Ticket{}, types.EncryptionKey{}, false, errors.New("kerberos client lease is nil")
	}
	request, explicitRealm := splitSPNRealm(spn)
	if request == "" || len(spn) > maxSPNLen {
		return messages.Ticket{}, types.EncryptionKey{}, false, errors.New("invalid service principal name")
	}
	var ticket messages.Ticket
	var key types.EncryptionKey
	var cached bool
	err := lease.Use(ctx, func(value *client.Client) error {
		routingRealm := realmForSPN(value, spn)
		identity := request + "@" + routingRealm
		if err := lease.ReserveSPN(identity, maxReservedSPNsPerLease); err != nil {
			return err
		}
		ensureRealmKDCs(value.Config(), routingRealm, []string{contextKDCURL})
		setExplicitRealm(value.Config(), request, explicitRealm)
		var lookupErr error
		ticket, key, cached, lookupErr = selectServiceTicket(value, lease.entry.control, request, routingRealm, explicitRealm, observeCache)
		if lookupErr != nil {
			return lookupErr
		}
		encoded, err := ticket.Marshal()
		if err != nil {
			return errors.New("invalid Kerberos service ticket")
		}
		var copied messages.Ticket
		if err := copied.Unmarshal(encoded); err != nil {
			return errors.New("invalid Kerberos service ticket")
		}
		ticket = copied
		key.KeyValue = bytes.Clone(key.KeyValue)
		return nil
	})
	if err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, false, err
	}
	return ticket, key, cached, nil
}

func selectServiceTicket(value *client.Client, control *clientControl, request, routingRealm, explicitRealm string, observeCache func(bool)) (messages.Ticket, types.EncryptionKey, bool, error) {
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
	if cfg == nil || realm == "" {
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

func cachedServiceTicket(value *client.Client, control *clientControl, request, realm string) (messages.Ticket, types.EncryptionKey, bool, error) {
	// External cache validity follows the KDC clock rather than wall time.
	if control != nil && control.snapshot != nil {
		now := time.Now().Add(value.KDCTimeOffset())
		for _, entry := range control.snapshot.GetEntries() {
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

func fetchServiceTicket(value *client.Client, control *clientControl, request, realm string) (messages.Ticket, types.EncryptionKey, error) {
	ticket, key, err := value.GetServiceTicket(request)
	if err != nil {
		if control != nil {
			err = transportError(err, control.transport)
		}
		return messages.Ticket{}, types.EncryptionKey{}, err
	}
	if realm != "" && !strings.EqualFold(ticket.Realm, realm) {
		return messages.Ticket{}, types.EncryptionKey{}, errors.New("kerberos ticket realm mismatch")
	}
	return ticket, key, nil
}

// splitSPNRealm trims the request and uppercases its explicit realm, if present.
func splitSPNRealm(spn string) (string, string) {
	spn = strings.TrimSpace(spn)
	if index := strings.LastIndex(spn, "@"); index >= 0 {
		return strings.TrimSpace(spn[:index]), strings.ToUpper(strings.TrimSpace(spn[index+1:]))
	}
	return spn, ""
}

func realmForSPN(value *client.Client, spn string) string {
	if _, realm := splitSPNRealm(spn); realm != "" {
		return realm
	}
	if value != nil && value.Config() != nil {
		return strings.ToUpper(value.Config().LibDefaults.DefaultRealm)
	}
	return ""
}

// ensureRealmKDCs replaces the address list for a configured realm.
func ensureRealmKDCs(cfg *krbconfig.Config, realm string, kdcs []string) {
	if cfg == nil || realm == "" || len(kdcs) == 0 {
		return
	}
	upper := strings.ToUpper(realm)
	for index := range cfg.Realms {
		if !strings.EqualFold(cfg.Realms[index].Realm, upper) {
			continue
		}
		cfg.Realms[index].KDC = slices.Clone(kdcs)
		return
	}
	cfg.Realms = append(cfg.Realms, krbconfig.Realm{Realm: upper, KDC: slices.Clone(kdcs)})
}
