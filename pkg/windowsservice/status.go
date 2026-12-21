package windowsservice

import (
	"errors"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/proxylisteners"
)

// Report contains internal health observed by an engine owner.
type Report struct {
	Generation          uint64
	Listeners           listeners.Health
	DCs                 []dcrouter.HealthSnapshot
	Logging             logging.Health
	CredentialsVerified bool
	ServiceSID          string
	LDAPMetrics         *proxylisteners.LDAPMetrics
	Policy              *PolicyStatus
	Revision            uint64
	ReloadPreparing     bool
	ReloadFailed        bool
	RetiredGenerations  int
}

// EndpointStatus describes one published listener health record.
type EndpointStatus struct {
	Service    string         `json:"service"`
	Address    netip.AddrPort `json:"address"`
	Transport  string         `json:"transport"`
	State      string         `json:"state"`
	RetryCount uint64         `json:"retry_count"`
	ErrorCode  uint64         `json:"error_code"`
	NextRetry  time.Time      `json:"next_retry"`
}

// DCStatus describes bounded health evidence for one domain-controller role.
type DCStatus struct {
	Host       string                `json:"host"`
	Role       dcrouter.DCRole       `json:"role"`
	State      dcrouter.HealthStatus `json:"state"`
	Reason     dcrouter.FailureKind  `json:"reason"`
	Generation uint64                `json:"generation"`
	Revision   uint64                `json:"revision"`
	At         time.Time             `json:"at"`
	NextProbe  time.Time             `json:"next_probe"`
}

// Status is the versioned service health exposed through control queries.
type Status struct {
	SchemaVersion       int                         `json:"schema_version"`
	Name                string                      `json:"name"`
	Instance            string                      `json:"instance"`
	ProcessID           int                         `json:"process_id"`
	ProcessState        string                      `json:"process_state"`
	Readiness           string                      `json:"readiness"`
	Generation          uint64                      `json:"configuration_generation"`
	Listeners           []EndpointStatus            `json:"listeners"`
	DCs                 []DCStatus                  `json:"dc_health"`
	DCsOmitted          int                         `json:"dc_health_omitted,omitempty"`
	Logging             logging.Health              `json:"logging"`
	CredentialsVerified bool                        `json:"credentials_verified"`
	ServiceSID          string                      `json:"service_sid,omitempty"`
	LDAPMetrics         *proxylisteners.LDAPMetrics `json:"ldap_metrics,omitempty"`
	Policy              *PolicyStatus               `json:"effective_policy,omitempty"`
	Revision            uint64                      `json:"policy_revision,omitempty"`
	ReloadPreparing     bool                        `json:"reload_preparing,omitempty"`
	ReloadFailed        bool                        `json:"reload_failed,omitempty"`
	RetiredGenerations  int                         `json:"retired_generations,omitempty"`
}

const (
	maxServiceNameLen = 64
	maxStatusDCs      = 64
)

func validName(name string) error {
	if len(name) > maxServiceNameLen || name != "adbind" && !strings.HasPrefix(name, "adbind-") {
		return errors.New("service name must be adbind or a bounded adbind- instance")
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return errors.New("invalid service instance name")
		}
	}
	return nil
}

func makeStatus(name, instance, phase string, report Report) Status {
	status := Status{
		SchemaVersion: controlSchemaVersion, Name: name, Instance: instance, ProcessID: os.Getpid(),
		ProcessState: phase, Readiness: "unavailable", Generation: report.Generation,
		Logging: report.Logging, CredentialsVerified: report.CredentialsVerified, ServiceSID: report.ServiceSID,
		LDAPMetrics: report.LDAPMetrics,
		DCs:         make([]DCStatus, 0, min(len(report.DCs), maxStatusDCs)),
		Listeners:   make([]EndpointStatus, 0, len(report.Listeners.Endpoints)),
	}
	status.Policy, status.Revision = report.Policy, report.Revision
	status.ReloadPreparing, status.ReloadFailed, status.RetiredGenerations = report.ReloadPreparing, report.ReloadFailed, report.RetiredGenerations
	for _, dc := range report.DCs {
		if len(status.DCs) == maxStatusDCs {
			status.DCsOmitted++
			continue
		}
		status.DCs = append(status.DCs, DCStatus{
			Host: dc.Host, Role: dc.Role, State: dc.Status, Reason: dc.Reason,
			Generation: dc.Generation, Revision: dc.Revision, At: dc.At.UTC(), NextProbe: dc.NextProbe.UTC(),
		})
	}
	bound, enabled, roles := appendListenerStatus(&status, report.Listeners)
	if phase != "running" || bound == 0 {
		return status
	}
	status.Readiness = "degraded"
	if bound == enabled && rolesHealthy(roles, report.DCs) && localLoggingHealthy(report.Logging) {
		status.Readiness = "ready"
	}
	return status
}

func appendListenerStatus(status *Status, health listeners.Health) (int, int, map[dcrouter.DCRole]bool) {
	bound, enabled := 0, 0
	roles := make(map[dcrouter.DCRole]bool, 3)
	for _, endpoint := range health.Endpoints {
		status.Listeners = append(status.Listeners, EndpointStatus{
			Service: endpoint.Service, Address: endpoint.Address,
			Transport: endpoint.Transport, State: endpoint.State, RetryCount: endpoint.RetryCount,
			ErrorCode: endpoint.ErrorCode, NextRetry: endpoint.NextRetry.UTC(),
		})
		if endpoint.State != "disabled" {
			enabled++
			switch endpoint.Service {
			case "dns":
				roles[dcrouter.DCRoleDNS] = false
			case "kerberos":
				roles[dcrouter.DCRoleKRB] = false
			case "ldap":
				roles[dcrouter.DCRoleLDAP] = false
			}
		}
		if endpoint.State == "bound" {
			bound++
		}
	}
	return bound, enabled, roles
}

func rolesHealthy(roles map[dcrouter.DCRole]bool, dcs []dcrouter.HealthSnapshot) bool {
	for _, dc := range dcs {
		if dc.Status == dcrouter.HealthHealthy {
			for role := range roles {
				if dc.Role&role != 0 {
					roles[role] = true
				}
			}
		}
	}
	healthy := len(roles) > 0
	for _, ready := range roles {
		healthy = healthy && ready
	}
	return healthy
}

func localLoggingHealthy(health logging.Health) bool {
	local := false
	for _, sink := range health.Sinks {
		if sink.State != "healthy" {
			return false
		}
		local = local || sink.Local
	}
	return local
}
