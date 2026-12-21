package domain

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

// Bound repair work separately from the enclosing request's total budget.
const (
	ldapRecoveryTimeout  = 5 * time.Second
	ldapAttemptTimeout   = 2 * time.Second
	ldapRecoveryLimit    = 2
	maxLDAPDialAddresses = 2
	ldapReadHedgeDelay   = 100 * time.Millisecond
)

func (d *Domain) recoverLDAPContext(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, ldapRecoveryTimeout)
	defer cancel()
	select {
	case <-d.stopCh:
		return
	default:
	}
	d.stateMu.RLock()
	started := d.stateDCRouter
	d.stateMu.RUnlock()
	if started && d.cfg.Resolver != nil {
		_ = d.cfg.Routing.DiscoverDomainContext(ctx, d.dnsDomain, d.cfg.Resolver)
	}
	count := 0
	for _, dc := range d.router.GetAllDCsWithRole(dcrouter.DCRoleLDAP) {
		if ctx.Err() != nil || count >= ldapRecoveryLimit {
			return
		}
		if d.recoverLDAPController(ctx, dc) {
			count++
		}
	}
}

// recoverLDAPController reports whether this controller used the recovery budget.
func (d *Domain) recoverLDAPController(ctx context.Context, dc dcrouter.DC) bool {
	host := strings.ToLower(dc.FQDN)
	d.mu.RLock()
	client, endpoint := d.dcClients[host], d.ldapEndpoints[host]
	d.mu.RUnlock()
	status := d.router.Health(dc.FQDN, dcrouter.DCRoleLDAP)
	if client != nil {
		if endpoint != endpointSignature(toAdDC(dc, "")) {
			d.connectLDAPDCContext(ctx, d.cfg, toAdDC(dc, ""))
			return true
		}
		unhealthy := status.Status == dcrouter.HealthUnavailable || status.Status == dcrouter.HealthDegraded
		return unhealthy && d.probeLDAPRecovery(ctx, dc.FQDN, client)
	}
	if status.Reason == dcrouter.FailureCredentials || status.Reason == dcrouter.FailureAuthorization {
		return false
	}
	d.connectLDAPDCContext(ctx, d.cfg, toAdDC(dc, ""))
	return true
}

// probeLDAPRecovery reports whether a probe was admitted and used the recovery budget.
func (d *Domain) probeLDAPRecovery(ctx context.Context, host string, client *ldapclient.ADClient) bool {
	if client.LDAPConn() == nil {
		return false
	}
	candidate := ldapClientCandidate{fqdn: strings.ToLower(host), client: client}
	release, borrowed := d.borrowLDAPClient(candidate)
	if !borrowed {
		return false
	}
	attempt, admitted := d.router.BeginAttempt(host, dcrouter.DCRoleLDAP)
	if !admitted {
		release()
		return false
	}
	probeCtx, stopProbe := context.WithTimeout(ctx, ldapAttemptTimeout)
	_, err := client.WithContext(probeCtx).Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false, "(objectClass=*)", []string{attrHighestCommittedUSN}, nil))
	stopProbe()
	release()
	d.mu.RLock()
	current := d.dcClients[candidate.fqdn] == client
	d.mu.RUnlock()
	if ctx.Err() != nil || !current {
		err = context.Canceled
	}
	d.router.FinishAttempt(attempt, err)
	if ctx.Err() == nil && dcrouter.ClassifyError(err) == dcrouter.FailureTransport {
		d.retireLDAPCandidate(candidate)
	}
	return true
}

func (d *Domain) ldapRecoveryNeeded() bool {
	status := d.router.ServiceHealth(dcrouter.DCRoleLDAP).Status
	if status == dcrouter.HealthUnavailable || status == dcrouter.HealthDegraded || status == dcrouter.HealthUnknown {
		return true
	}
	for _, dc := range d.router.GetAllDCsWithRole(dcrouter.DCRoleLDAP) {
		host := strings.ToLower(dc.FQDN)
		d.mu.RLock()
		connected := d.dcClients[host] != nil
		endpoint := d.ldapEndpoints[host]
		d.mu.RUnlock()
		if connected && endpoint != endpointSignature(toAdDC(dc, "")) {
			return true
		}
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
	closeClient := d.retireLDAPClientLocked(client)
	d.mu.Unlock()
	if closeClient {
		d.closeRetiredLDAPClient(client)
	}
}

func (d *Domain) borrowLDAPClient(candidate ldapClientCandidate) (func(), bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	select {
	case <-d.stopCh:
		return nil, false
	default:
	}
	if candidate.client == nil || d.dcClients[candidate.fqdn] != candidate.client {
		return nil, false
	}
	if d.ldapBorrowers == nil {
		d.ldapBorrowers = make(map[*ldapclient.ADClient]int)
	}
	d.ldapBorrowers[candidate.client]++
	var once sync.Once
	return func() {
		once.Do(func() {
			d.mu.Lock()
			d.ldapBorrowers[candidate.client]--
			closeClient := d.ldapRetired[candidate.client] && d.ldapBorrowers[candidate.client] == 0
			if d.ldapBorrowers[candidate.client] == 0 {
				delete(d.ldapBorrowers, candidate.client)
			}
			d.notifyLDAPDrainLocked()
			d.mu.Unlock()
			if closeClient {
				d.closeRetiredLDAPClient(candidate.client)
			}
		})
	}, true
}

// The caller holds d.mu while removing/replacing the current client, so Close
// cannot miss an in-flight retirement between the current and retired maps.
func (d *Domain) retireLDAPClientLocked(client *ldapclient.ADClient) bool {
	if client == nil || d.ldapRetired[client] {
		return false
	}
	if d.ldapRetired == nil {
		d.ldapRetired = make(map[*ldapclient.ADClient]bool)
	}
	d.ldapRetired[client] = true
	return d.ldapBorrowers[client] == 0
}

func (d *Domain) closeRetiredLDAPClient(client *ldapclient.ADClient) {
	defer func() {
		if recovered := recover(); recovered != nil {
			d.errorf("[DOMAIN] closing retired LDAP client panicked: %v", recovered)
		}
		d.mu.Lock()
		delete(d.ldapRetired, client)
		d.notifyLDAPDrainLocked()
		d.mu.Unlock()
	}()
	if client != nil {
		client.Close()
	}
}

func (d *Domain) notifyLDAPDrainLocked() {
	if d.ldapDrainChanged != nil {
		close(d.ldapDrainChanged)
		d.ldapDrainChanged = nil
	}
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
	retired := d.retireRemovedLDAPClientsLocked(desired)
	for host := range d.ldapConnecting {
		if signature, present := desired[host]; !present || d.ldapPendingEndpoints[host] != signature {
			d.ldapGeneration[host]++
		}
	}
	d.mu.Unlock()
	for _, client := range retired {
		d.closeRetiredLDAPClient(client)
	}
}

func (d *Domain) retireRemovedLDAPClientsLocked(desired map[string]string) []*ldapclient.ADClient {
	retired := make([]*ldapclient.ADClient, 0)
	for host, client := range d.dcClients {
		signature, present := desired[host]
		if present {
			if d.ldapEndpoints[host] != signature {
				d.ldapGeneration[host]++
			}
			continue
		}
		delete(d.dcClients, host)
		delete(d.lastUSN, host)
		delete(d.ldapEndpoints, host)
		d.ldapGeneration[host]++
		if d.retireLDAPClientLocked(client) {
			retired = append(retired, client)
		}
	}
	return retired
}

// DirectoryDialer connects to the directory endpoints of a selected controller.
type DirectoryDialer struct {
	dc    AdDC
	guard *netutil.LoopGuard
}

// DialContext connects to the controller using the port in address.
func (dialer DirectoryDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dial := net.Dialer{Timeout: ldapAttemptTimeout, Control: dialer.guard.Control}
	if len(dialer.dc.IPs) == 0 {
		conn, err := dial.DialContext(ctx, network, address)
		if err != nil {
			return conn, fmt.Errorf("dial directory server: %w", err)
		}
		return conn, nil
	}
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("parse directory server port: %w", err)
	}
	for index, ip := range dialer.dc.IPs {
		if index >= maxLDAPDialAddresses || ctx.Err() != nil {
			break
		}
		conn, dialErr := dial.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		err = dialErr
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return nil, fmt.Errorf("dial resolved LDAP addresses: %w", contextErr)
	}
	return nil, err
}
