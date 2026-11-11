package credential

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v8/client"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

const ContextKDCURL = "https://operation.invalid/KdcProxy"

func ServiceTicket(ctx context.Context, lease *Lease, spn string) (messages.Ticket, types.EncryptionKey, bool, error) {
	return ServiceTicketObserved(ctx, lease, spn, nil)
}

func ServiceTicketObserved(ctx context.Context, lease *Lease, spn string, observeCache func(bool)) (messages.Ticket, types.EncryptionKey, bool, error) {
	ticket, key, cached, _, err := serviceTicket(ctx, lease, spn, observeCache, false)
	return ticket, key, cached, err
}

// ServiceTicketWithDetails captures validity under the same serialized operation
// that selects the ticket/key. Diagnostic limitations never fail authentication.
func ServiceTicketWithDetails(ctx context.Context, lease *Lease, spn string) (messages.Ticket, types.EncryptionKey, bool, ServiceTicketDetails, error) {
	return serviceTicket(ctx, lease, spn, nil, true)
}

func serviceTicket(ctx context.Context, lease *Lease, spn string, observeCache func(bool), details bool) (messages.Ticket, types.EncryptionKey, bool, ServiceTicketDetails, error) {
	request, explicitRealm := SplitSPNRealm(spn)
	if request == "" || len(spn) > 1024 {
		return messages.Ticket{}, types.EncryptionKey{}, false, ServiceTicketDetails{}, fmt.Errorf("invalid service principal name")
	}
	var ticket messages.Ticket
	var key types.EncryptionKey
	var cached bool
	var metadata ServiceTicketDetails
	err := lease.Use(ctx, func(value *client.Client) error {
		routingRealm := realmForSPN(value, spn)
		identity := request + "@" + routingRealm
		if err := lease.ReserveSPN(identity, 64); err != nil {
			return err
		}
		EnsureRealmKDCs(value.Config, routingRealm, []string{ContextKDCURL}, true)
		if explicitRealm != "" {
			if value.Config.DomainRealm == nil {
				value.Config.DomainRealm = make(krbconfig.DomainRealm)
			}
			parts := strings.Split(request, "/")
			if len(parts) > 1 {
				value.Config.DomainRealm[strings.ToLower(parts[1])] = routingRealm
			}
		}
		// External cache validity follows its KDC clock, not the vendor cache's
		// wall-clock test (which may otherwise renew a still-valid ticket).
		if control := lease.entry.control; control != nil && control.Snapshot != nil {
			now := time.Now().Add(value.KDCTimeOffset())
			for _, entry := range control.Snapshot.GetEntries() {
				if entry.Server.PrincipalName.PrincipalNameString() == request &&
					strings.EqualFold(entry.Server.Realm, routingRealm) &&
					!now.Before(entry.StartTime) && now.Before(entry.EndTime) {
					if err := ticket.Unmarshal(entry.Ticket); err != nil {
						return fmt.Errorf("invalid external service ticket")
					}
					key, cached = entry.Key, true
					break
				}
			}
		}
		if !cached {
			ticket, key, cached = value.GetCachedTicket(request)
		}
		if cached && explicitRealm != "" && !strings.EqualFold(ticket.Realm, explicitRealm) {
			return fmt.Errorf("cached Kerberos ticket realm mismatch")
		}
		if observeCache != nil {
			observeCache(cached)
		}
		if !cached {
			var err error
			ticket, key, err = value.GetServiceTicket(request)
			if err != nil {
				if lease.entry.control != nil {
					err = transportError(err, lease.entry.control.Transport)
				}
				return err
			}
			if explicitRealm != "" && !strings.EqualFold(ticket.Realm, explicitRealm) {
				return fmt.Errorf("kerberos ticket realm mismatch")
			}
		}
		encoded, err := ticket.Marshal()
		if err != nil {
			return fmt.Errorf("invalid Kerberos service ticket")
		}
		var copied messages.Ticket
		if err := copied.Unmarshal(encoded); err != nil {
			return fmt.Errorf("invalid Kerberos service ticket")
		}
		if details {
			metadata = selectedTicketDetails(value, encoded, key)
		}
		ticket = copied
		key.KeyValue = append([]byte(nil), key.KeyValue...)
		return nil
	})
	if err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, false, ServiceTicketDetails{}, err
	}
	return ticket, key, cached, metadata, nil
}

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
	if value != nil && value.Config != nil {
		return strings.ToUpper(value.Config.LibDefaults.DefaultRealm)
	}
	return ""
}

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
			exists := false
			for _, existing := range cfg.Realms[index].KDC {
				if existing == kdc {
					exists = true
					break
				}
			}
			if !exists {
				cfg.Realms[index].KDC = append(cfg.Realms[index].KDC, kdc)
			}
		}
		return
	}
	cfg.Realms = append(cfg.Realms, krbconfig.Realm{Realm: upper, KDC: append([]string(nil), kdcs...)})
}
