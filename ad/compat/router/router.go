package router

import (
	"context"

	"github.com/otuschhoff/adbind/ad/internal/route"
)

type (
	DCRole             = route.DCRole
	OnDcAdd            = route.OnDcAdd
	OnDcRemove         = route.OnDcRemove
	OnDcRoleAddLDAP    = route.OnDcRoleAddLDAP
	OnDcRoleRemoveLDAP = route.OnDcRoleRemoveLDAP
	OnDcRoleAddKRB     = route.OnDcRoleAddKRB
	OnDcRoleRemoveKRB  = route.OnDcRoleRemoveKRB
	OnDcRoleAddDNS     = route.OnDcRoleAddDNS
	OnDcRoleRemoveDNS  = route.OnDcRoleRemoveDNS
	DC                 = route.DC
	TopologySnapshot   = route.TopologySnapshot
	Router             = route.Router
	HealthStatus       = route.HealthStatus
	HealthSnapshot     = route.HealthSnapshot
	Attempt            = route.Attempt
	FailureKind        = route.FailureKind
	Options            = route.Options
	State              = route.State
	SavedDC            = route.SavedDC
)

// HostResult holds the addresses or error for one resolved target.
type HostResult = route.HostResult

// ResolveHosts resolves targets with the router's bounded, joined worker pool.
func ResolveHosts(ctx context.Context, hosts []string, lookup func(context.Context, string) ([]string, error)) map[string]HostResult {
	return route.ResolveHosts(ctx, hosts, lookup)
}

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

var NewRouter = route.NewRouter
