package dcrouter

import (
	"github.com/otuschhoff/adbind/internal/dcroute"
	"github.com/otuschhoff/adbind/pkg/logging"
)

type (
	// DCRole identifies a capability advertised by a domain controller.
	DCRole = dcroute.DCRole
	// OnDcAdd is called when a router discovers a new domain controller.
	OnDcAdd = dcroute.OnDcAdd
	// OnDcRemove is called when a router removes a domain controller.
	OnDcRemove = dcroute.OnDcRemove
	// OnDcRoleAddLDAP is called when a controller becomes LDAP-capable.
	OnDcRoleAddLDAP = dcroute.OnDcRoleAddLDAP
	// OnDcRoleRemoveLDAP is called when a controller loses LDAP capability.
	OnDcRoleRemoveLDAP = dcroute.OnDcRoleRemoveLDAP
	// OnDcRoleAddKRB is called when a controller becomes Kerberos-capable.
	OnDcRoleAddKRB = dcroute.OnDcRoleAddKRB
	// OnDcRoleRemoveKRB is called when a controller loses Kerberos capability.
	OnDcRoleRemoveKRB = dcroute.OnDcRoleRemoveKRB
	// OnDcRoleAddDNS is called when a controller becomes DNS-capable.
	OnDcRoleAddDNS = dcroute.OnDcRoleAddDNS
	// OnDcRoleRemoveDNS is called when a controller loses DNS capability.
	OnDcRoleRemoveDNS = dcroute.OnDcRoleRemoveDNS
	// DC describes a discovered domain controller and its capabilities.
	DC = dcroute.DC
	// TopologySnapshot is an immutable view of the discovered topology.
	TopologySnapshot = dcroute.TopologySnapshot
	// Router selects healthy domain controllers for a domain.
	Router = dcroute.Router
	// HealthStatus summarizes the observed health of a controller.
	HealthStatus = dcroute.HealthStatus
	// HealthSnapshot records a controller health observation.
	HealthSnapshot = dcroute.HealthSnapshot
	// Attempt tracks an in-flight operation against a controller.
	Attempt = dcroute.Attempt
	// FailureKind classifies routing failures by retry behavior and cause.
	FailureKind = dcroute.FailureKind
)

const (
	// DCRoleLDAP marks LDAP service capability.
	DCRoleLDAP = dcroute.DCRoleLDAP
	// DCRoleKRB marks Kerberos service capability.
	DCRoleKRB = dcroute.DCRoleKRB
	// DCRoleDNS marks DNS service capability.
	DCRoleDNS = dcroute.DCRoleDNS
	// DCRoleNTP marks NTP service capability.
	DCRoleNTP = dcroute.DCRoleNTP
	// DCRoleReadOnly marks a read-only domain controller.
	DCRoleReadOnly = dcroute.DCRoleReadOnly
	// DCRoleFSMO marks a flexible single-master operation role holder.
	DCRoleFSMO = dcroute.DCRoleFSMO
	// HealthUnknown indicates that no usable health result exists.
	HealthUnknown = dcroute.HealthUnknown
	// HealthHealthy indicates that the controller accepted recent operations.
	HealthHealthy = dcroute.HealthHealthy
	// HealthDegraded indicates reduced controller health.
	HealthDegraded = dcroute.HealthDegraded
	// HealthUnavailable indicates that the controller is unavailable.
	HealthUnavailable = dcroute.HealthUnavailable
	// HealthStopped indicates that health monitoring has stopped.
	HealthStopped = dcroute.HealthStopped
	// FailureNone indicates no failure.
	FailureNone = dcroute.FailureNone
	// FailureCanceled indicates request cancellation.
	FailureCanceled = dcroute.FailureCanceled
	// FailureTransport indicates a transport failure.
	FailureTransport = dcroute.FailureTransport
	// FailureTimeout indicates an operation timeout.
	FailureTimeout = dcroute.FailureTimeout
	// FailureUnavailable indicates a temporarily unavailable service.
	FailureUnavailable = dcroute.FailureUnavailable
	// FailureAuthorization indicates an authorization failure.
	FailureAuthorization = dcroute.FailureAuthorization
	// FailureCredentials indicates invalid credentials.
	FailureCredentials = dcroute.FailureCredentials
	// FailureNotFound indicates that the requested principal or record was absent.
	FailureNotFound = dcroute.FailureNotFound
	// FailureOther indicates an unclassified failure.
	FailureOther = dcroute.FailureOther
	// FailureProtection indicates a protocol protection failure.
	FailureProtection = dcroute.FailureProtection
)

// NewRouter creates an empty domain-controller dcroute.
func NewRouter(appLogger *logging.Logger) *Router { return newRouter(appLogger, "", false, nil) }

func newRouter(appLogger *logging.Logger, domain string, enabled bool, owner *Owner) *Router {
	opts := dcroute.Options{
		Domain: domain, Debug: enabled, Classify: ClassifyError,
		Resolve: func(host string) ([]string, error) { return ResolveDCIPs(appLogger, host) },
		Log: func(level, format string, args ...any) {
			if appLogger == nil {
				return
			}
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
	return dcroute.NewRouter(opts)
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
