// Package router bridges the sibling application's DC router to the SDK engine.
package router

import (
	"context"

	"github.com/otuschhoff/adbind/ad/internal/route"
)

type (
	// DCRole is the set of roles an endpoint serves.
	DCRole = route.DCRole
	// OnDcAdd handles an endpoint addition.
	OnDcAdd = route.OnDcAdd
	// OnDcRemove handles an endpoint removal.
	OnDcRemove = route.OnDcRemove
	// OnDcRoleAddLDAP handles an LDAP role addition.
	OnDcRoleAddLDAP = route.OnDcRoleAddLDAP
	// OnDcRoleRemoveLDAP handles an LDAP role removal.
	OnDcRoleRemoveLDAP = route.OnDcRoleRemoveLDAP
	// OnDcRoleAddKRB handles a Kerberos role addition.
	OnDcRoleAddKRB = route.OnDcRoleAddKRB
	// OnDcRoleRemoveKRB handles a Kerberos role removal.
	OnDcRoleRemoveKRB = route.OnDcRoleRemoveKRB
	// OnDcRoleAddDNS handles a DNS role addition.
	OnDcRoleAddDNS = route.OnDcRoleAddDNS
	// OnDcRoleRemoveDNS handles a DNS role removal.
	OnDcRoleRemoveDNS = route.OnDcRoleRemoveDNS
	// DC describes a domain controller endpoint.
	DC = route.DC
	// TopologySnapshot captures the router's topology.
	TopologySnapshot = route.TopologySnapshot
	// Router owns endpoint selection and role health.
	Router = route.Router
	// HealthStatus describes the state of a role at an endpoint.
	HealthStatus = route.HealthStatus
	// HealthSnapshot captures current routing health.
	HealthSnapshot = route.HealthSnapshot
	// Attempt identifies an admitted route attempt.
	Attempt = route.Attempt
	// FailureKind classifies an attempt's outcome.
	FailureKind = route.FailureKind
	// Options configures the router and its callbacks.
	Options = route.Options
	// State holds persistable router topology.
	State = route.State
	// SavedDC pairs a persisted controller with its site membership.
	SavedDC = route.SavedDC
)

// HostResult holds the addresses or error for one resolved target.
type HostResult = route.HostResult

// ResolveHosts resolves targets with the router's bounded, joined worker pool.
func ResolveHosts(ctx context.Context, hosts []string, lookup func(context.Context, string) ([]string, error)) map[string]HostResult {
	return route.ResolveHosts(ctx, hosts, lookup)
}

// Shared endpoint roles, health states, and failure classifications.
const (
	DCRoleLDAP           = route.DCRoleLDAP
	DCRoleKRB            = route.DCRoleKRB
	DCRoleDNS            = route.DCRoleDNS
	DCRoleNTP            = route.DCRoleNTP
	DCRoleReadOnly       = route.DCRoleReadOnly
	DCRoleFSMO           = route.DCRoleFSMO
	HealthUnknown        = route.HealthUnknown
	HealthHealthy        = route.HealthHealthy
	HealthDegraded       = route.HealthDegraded
	HealthUnavailable    = route.HealthUnavailable
	HealthStopped        = route.HealthStopped
	FailureNone          = route.FailureNone
	FailureCanceled      = route.FailureCanceled
	FailureTransport     = route.FailureTransport
	FailureTimeout       = route.FailureTimeout
	FailureUnavailable   = route.FailureUnavailable
	FailureAuthorization = route.FailureAuthorization
	FailureCredentials   = route.FailureCredentials
	FailureNotFound      = route.FailureNotFound
	FailureOther         = route.FailureOther
	FailureProtection    = route.FailureProtection
)

// NewRouter constructs the shared routing engine.
var NewRouter = route.NewRouter //nolint:gochecknoglobals // Preserve assignability of the existing constructor binding.
