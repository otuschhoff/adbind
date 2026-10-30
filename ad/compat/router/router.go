package router

import "github.com/otuschhoff/adbind/ad/internal/route"

type DCRole = route.DCRole
type OnDcAdd = route.OnDcAdd
type OnDcRemove = route.OnDcRemove
type OnDcRoleAddLDAP = route.OnDcRoleAddLDAP
type OnDcRoleRemoveLDAP = route.OnDcRoleRemoveLDAP
type OnDcRoleAddKRB = route.OnDcRoleAddKRB
type OnDcRoleRemoveKRB = route.OnDcRoleRemoveKRB
type OnDcRoleAddDNS = route.OnDcRoleAddDNS
type OnDcRoleRemoveDNS = route.OnDcRoleRemoveDNS
type DC = route.DC
type TopologySnapshot = route.TopologySnapshot
type Router = route.Router
type HealthStatus = route.HealthStatus
type HealthSnapshot = route.HealthSnapshot
type Attempt = route.Attempt
type FailureKind = route.FailureKind
type Options = route.Options
type State = route.State
type SavedDC = route.SavedDC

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
