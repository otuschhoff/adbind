package domain

import (
	"context"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
)

func (d *Domain) recoverLDAPContext(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	select {
	case <-d.stopCh:
		return
	default:
	}
	d.stateMu.RLock()
	started := d.stateDCRouter
	d.stateMu.RUnlock()
	if started && dns.IsResolverInitialized() {
		_ = dcrouter.DiscoverDomainContext(ctx, d.dnsDomain)
	}
	count := 0
	for _, dc := range d.router.GetAllDCsWithRole(dcrouter.DCRoleLDAP) {
		if ctx.Err() != nil || count >= 2 {
			return
		}
		d.mu.RLock()
		client := d.dcClients[strings.ToLower(dc.FQDN)]
		d.mu.RUnlock()
		status := d.router.Health(dc.FQDN, dcrouter.DCRoleLDAP)
		if client != nil {
			if (status.Status == dcrouter.HealthUnavailable || status.Status == dcrouter.HealthDegraded) && client.LDAPConn() != nil {
				attempt, admitted := d.router.BeginAttempt(dc.FQDN, dcrouter.DCRoleLDAP)
				if !admitted {
					continue
				}
				probeCtx, stopProbe := context.WithTimeout(ctx, 2*time.Second)
				_, err := client.WithContext(probeCtx).Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false, "(objectClass=*)", []string{"highestCommittedUSN"}, nil))
				stopProbe()
				d.mu.RLock()
				current := d.dcClients[strings.ToLower(dc.FQDN)] == client
				d.mu.RUnlock()
				if ctx.Err() != nil || !current {
					err = context.Canceled
				}
				d.router.FinishAttempt(attempt, err)
				if ctx.Err() == nil && dcrouter.ClassifyError(err) == dcrouter.FailureTransport {
					d.retireLDAPCandidate(ldapClientCandidate{fqdn: strings.ToLower(dc.FQDN), client: client})
				}
				count++
			}
			continue
		}
		if status.Reason == dcrouter.FailureCredentials || status.Reason == dcrouter.FailureAuthorization {
			continue
		}
		d.connectLDAPDCContext(ctx, d.cfg, toAdDC(dc, ""))
		count++
	}
}

func (d *Domain) ldapRecoveryNeeded() bool {
	status := d.router.ServiceHealth(dcrouter.DCRoleLDAP).Status
	if status == dcrouter.HealthUnavailable || status == dcrouter.HealthDegraded || status == dcrouter.HealthUnknown {
		return true
	}
	for _, dc := range d.router.GetAllDCsWithRole(dcrouter.DCRoleLDAP) {
		d.mu.RLock()
		connected := d.dcClients[strings.ToLower(dc.FQDN)] != nil
		d.mu.RUnlock()
		health := d.router.Health(dc.FQDN, dcrouter.DCRoleLDAP)
		if !connected && health.Reason != dcrouter.FailureCredentials && health.Reason != dcrouter.FailureAuthorization {
			return true
		}
	}
	return false
}

func (d *Domain) retireLDAPCandidate(candidate ldapClientCandidate) {
	d.mu.Lock()
	client := d.dcClients[candidate.fqdn]
	if client == nil || client != candidate.client {
		d.mu.Unlock()
		return
	}
	delete(d.dcClients, candidate.fqdn)
	delete(d.lastUSN, candidate.fqdn)
	delete(d.ldapEndpoints, candidate.fqdn)
	if d.ldapGeneration == nil {
		d.ldapGeneration = make(map[string]uint64)
	}
	d.ldapGeneration[candidate.fqdn]++
	d.mu.Unlock()
	client.Close()
}

func endpointSignature(dc AdDC) string {
	addresses := make([]string, 0, len(dc.IPs))
	for _, address := range dc.IPs {
		addresses = append(addresses, address.String())
	}
	sort.Strings(addresses)
	return strings.Join(addresses, ",")
}

func (d *Domain) reconcileLDAPSnapshot(snapshot dcrouter.TopologySnapshot) {
	desired := make(map[string]string)
	for _, dc := range snapshot.DCs {
		if dc.HasRole(dcrouter.DCRoleLDAP) {
			desired[strings.ToLower(dc.FQDN)] = endpointSignature(toAdDC(dc, ""))
		}
	}
	d.mu.Lock()
	select {
	case <-d.stopCh:
		d.mu.Unlock()
		return
	default:
	}
	if snapshot.Generation <= d.ldapTopologyGeneration {
		d.mu.Unlock()
		return
	}
	d.ldapTopologyGeneration = snapshot.Generation
	if d.ldapGeneration == nil {
		d.ldapGeneration = make(map[string]uint64)
	}
	retired := make([]interface{ Close() }, 0)
	for host, client := range d.dcClients {
		signature, present := desired[host]
		if !present || d.ldapEndpoints[host] != signature {
			delete(d.dcClients, host)
			delete(d.lastUSN, host)
			delete(d.ldapEndpoints, host)
			d.ldapGeneration[host]++
			if client != nil {
				retired = append(retired, client)
			}
		}
	}
	for host := range d.ldapConnecting {
		if signature, present := desired[host]; !present || d.ldapPendingEndpoints[host] != signature {
			d.ldapGeneration[host]++
		}
	}
	d.mu.Unlock()
	for _, client := range retired {
		client.Close()
	}
}

type directoryDialer struct{ dc AdDC }

func (dialer directoryDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dial := net.Dialer{Timeout: 2 * time.Second}
	if len(dialer.dc.IPs) == 0 {
		return dial.DialContext(ctx, network, address)
	}
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	for index, ip := range dialer.dc.IPs {
		if index >= 2 || ctx.Err() != nil {
			break
		}
		conn, dialErr := dial.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		err = dialErr
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, err
}
