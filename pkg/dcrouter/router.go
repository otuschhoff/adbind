package dcrouter

import (
	"github.com/otuschhoff/adbind/ad/compat/router"
	"github.com/otuschhoff/adbind/pkg/logging"
)

type (
	// DCRole identifies a capability advertised by a domain controller.
	DCRole = router.DCRole
	// OnDcAdd is called when a router discovers a new domain controller.
	OnDcAdd = router.OnDcAdd
	// OnDcRemove is called when a router removes a domain controller.
	OnDcRemove = router.OnDcRemove
	// OnDcRoleAddLDAP is called when a controller becomes LDAP-capable.
	OnDcRoleAddLDAP = router.OnDcRoleAddLDAP
	// OnDcRoleRemoveLDAP is called when a controller loses LDAP capability.
	OnDcRoleRemoveLDAP = router.OnDcRoleRemoveLDAP
	// OnDcRoleAddKRB is called when a controller becomes Kerberos-capable.
	OnDcRoleAddKRB = router.OnDcRoleAddKRB
	// OnDcRoleRemoveKRB is called when a controller loses Kerberos capability.
	OnDcRoleRemoveKRB = router.OnDcRoleRemoveKRB
	// OnDcRoleAddDNS is called when a controller becomes DNS-capable.
	OnDcRoleAddDNS = router.OnDcRoleAddDNS
	// OnDcRoleRemoveDNS is called when a controller loses DNS capability.
	OnDcRoleRemoveDNS = router.OnDcRoleRemoveDNS
	// DC describes a discovered domain controller and its capabilities.
	DC = router.DC
	// TopologySnapshot is an immutable view of the discovered topology.
	TopologySnapshot = router.TopologySnapshot
	// Router selects healthy domain controllers for a domain.
	Router = router.Router
	// HealthStatus summarizes the observed health of a controller.
	HealthStatus = router.HealthStatus
	// HealthSnapshot records a controller health observation.
	HealthSnapshot = router.HealthSnapshot
	// Attempt tracks an in-flight operation against a controller.
	Attempt = router.Attempt
	// FailureKind classifies routing failures by retry behavior and cause.
	FailureKind = router.FailureKind
)

const (
	// DCRoleLDAP marks LDAP service capability.
	DCRoleLDAP = router.DCRoleLDAP
	// DCRoleKRB marks Kerberos service capability.
	DCRoleKRB = router.DCRoleKRB
	// DCRoleDNS marks DNS service capability.
	DCRoleDNS = router.DCRoleDNS
	// DCRoleNTP marks NTP service capability.
	DCRoleNTP = router.DCRoleNTP
	// DCRoleReadOnly marks a read-only domain controller.
	DCRoleReadOnly = router.DCRoleReadOnly
	// DCRoleFSMO marks a flexible single-master operation role holder.
	DCRoleFSMO = router.DCRoleFSMO
	// HealthUnknown indicates that no usable health result exists.
	HealthUnknown = router.HealthUnknown
	// HealthHealthy indicates that the controller accepted recent operations.
	HealthHealthy = router.HealthHealthy
	// HealthDegraded indicates reduced controller health.
	HealthDegraded = router.HealthDegraded
	// HealthUnavailable indicates that the controller is unavailable.
	HealthUnavailable = router.HealthUnavailable
	// HealthStopped indicates that health monitoring has stopped.
	HealthStopped = router.HealthStopped
	// FailureNone indicates no failure.
	FailureNone = router.FailureNone
	// FailureCanceled indicates request cancellation.
	FailureCanceled = router.FailureCanceled
	// FailureTransport indicates a transport failure.
	FailureTransport = router.FailureTransport
	// FailureTimeout indicates an operation timeout.
	FailureTimeout = router.FailureTimeout
	// FailureUnavailable indicates a temporarily unavailable service.
	FailureUnavailable = router.FailureUnavailable
	// FailureAuthorization indicates an authorization failure.
	FailureAuthorization = router.FailureAuthorization
	// FailureCredentials indicates invalid credentials.
	FailureCredentials = router.FailureCredentials
	// FailureNotFound indicates that the requested principal or record was absent.
	FailureNotFound = router.FailureNotFound
	// FailureOther indicates an unclassified failure.
	FailureOther = router.FailureOther
	// FailureProtection indicates a protocol protection failure.
	FailureProtection = router.FailureProtection
)

// NewRouter creates an empty domain-controller router.
func NewRouter(appLogger *logging.Logger) *Router { return newRouter(appLogger, "", false, nil) }

func newRouter(appLogger *logging.Logger, domain string, enabled bool, owner *Owner) *Router {
	opts := router.Options{
		Domain: domain, Debug: enabled, Classify: ClassifyError,
		Resolve: func(host string) ([]string, error) { return ResolveDCIPs(appLogger, host) }, Log: func(level, format string, args ...any) {
			switch level {
			case "debug":
				appLogger.Debugf(format, args...)
			case "warn":
				appLogger.Warnf(format, args...)
			default:
				appLogger.Infof(format, args...)
			}
		},
	}
	if owner != nil {
		opts.Persist = owner.PersistStateToPersistStore
		opts.LogPrefix = owner.domainLogPrefix
	}
	return router.NewRouter(opts)
}

func roleName(role DCRole) string {
	switch role {
	case DCRoleLDAP:
		return "LDAP"
	case DCRoleKRB:
		return "KRB"
	case DCRoleDNS:
		return "DNS"
	case DCRoleNTP:
		return "NTP"
	case DCRoleReadOnly:
		return "ReadOnly"
	case DCRoleFSMO:
		return "FSMO"
	default:
		return "Unknown"
	}
}
