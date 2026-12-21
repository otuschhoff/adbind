package domain

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/ldap/v3"
)

func (d *Domain) pollUSNLoop(interval time.Duration) {
	if interval <= 0 {
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			d.errorf("[DOMAIN] USN poll loop panicked: %v", recovered)
		}
	}()
	t := time.NewTicker(interval)
	defer t.Stop()

	for {
		select {
		case <-d.stopCh:
			return
		case <-t.C:
			d.pollOnce()
		}
	}
}

func (d *Domain) pollOnce() {
	d.mu.RLock()
	clients := make(map[string]*ldapclient.ADClient, len(d.dcClients))
	maps.Copy(clients, d.dcClients)
	d.mu.RUnlock()

	for fqdn, c := range clients {
		if c == nil {
			continue
		}
		if err := d.refreshDC(d.queryContext(), fqdn, c); err != nil {
			d.debugf("[DOMAIN] refresh failed dc=%s err=%v", fqdn, err)
		}
	}
}

func (d *Domain) refreshWatchedObjectsForDC(dcFQDN string) {
	d.mu.RLock()
	client := d.dcClients[dcFQDN]
	d.mu.RUnlock()
	if client != nil {
		_ = d.refreshDC(d.queryContext(), dcFQDN, client)
	}
}

func entryAttrsToLowerMap(e *ldap.Entry) map[string][]string {
	m := make(map[string][]string)
	if e == nil {
		return m
	}
	for _, a := range e.Attributes {
		if a == nil {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(a.Name))
		if name == "" {
			continue
		}
		if name == "grouptype" {
			// Keep the value count for the inventory's scalar validation.
			m[name] = append(m[name], a.Values...)
			if len(a.Values) == 0 {
				for _, raw := range a.ByteValues {
					m[name] = append(m[name], string(raw))
				}
			}
			continue
		}
		m[name] = slices.Clone(a.Values)
	}
	return m
}
