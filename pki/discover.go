package pki

import (
	"context"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/pki/internal/spn"
)

// MatchEnrollmentServicesForHost filters enrollment services matching host,
// falling back to DNS CNAME chain targets when no direct match is found.
func MatchEnrollmentServicesForHost(ctx context.Context, services []directory.EnrollmentService, host string) []directory.EnrollmentService {
	if matches := directory.FilterEnrollmentServicesByHost(services, host); len(matches) > 0 {
		return matches
	}
	for _, cname := range spn.ResolveCNAMEChain(ctx, host) {
		if matches := directory.FilterEnrollmentServicesByHost(services, cname); len(matches) > 0 {
			return matches
		}
	}
	return nil
}

// SelectEnrollmentService resolves a single (host, CA) pair from AD enrollment
// services given optional host and/or CA hints.
func SelectEnrollmentService(ctx context.Context, services []directory.EnrollmentService, host, ca string) (string, string, error) {
	if len(services) == 0 {
		return "", "", fmt.Errorf("%w (specify host and CA explicitly)", ErrNoEnrollmentServices)
	}

	host = strings.TrimSpace(host)
	ca = strings.TrimSpace(ca)

	if host != "" {
		return selectByHost(ctx, services, host, ca)
	}
	if ca != "" {
		return selectByCA(services, ca)
	}
	if len(services) == 1 {
		return services[0].DNSHostName, services[0].Name, nil
	}
	return "", "", fmt.Errorf("%w (%s); specify host and/or CA", ErrAmbiguousCA, FormatCAList(services))
}

func filterEnrollmentServicesByCA(services []directory.EnrollmentService, ca string) []directory.EnrollmentService {
	var filtered []directory.EnrollmentService
	for _, svc := range services {
		if strings.EqualFold(svc.Name, ca) || strings.EqualFold(svc.DisplayName, ca) {
			filtered = append(filtered, svc)
		}
	}
	return filtered
}

func selectByHost(ctx context.Context, services []directory.EnrollmentService, host, ca string) (string, string, error) {
	matches := MatchEnrollmentServicesForHost(ctx, services, host)
	if ca != "" && len(matches) > 0 {
		filtered := filterEnrollmentServicesByCA(matches, ca)
		if len(filtered) == 0 {
			return "", "", fmt.Errorf("%w named %q on host %q (available on host: %s)", ErrNoEnrollmentServices, ca, host, FormatCAList(matches))
		}
		matches = filtered
	}
	if len(matches) == 1 {
		return host, matches[0].Name, nil
	}
	if len(matches) > 1 {
		return "", "", fmt.Errorf("%w for host %q (%s); specify CA explicitly", ErrAmbiguousCA, host, FormatCAList(matches))
	}
	return "", "", fmt.Errorf("%w for host %q (available: %s); specify CA explicitly", ErrNoEnrollmentServices, host, FormatCAList(services))
}

func selectByCA(services []directory.EnrollmentService, ca string) (string, string, error) {
	matches := filterEnrollmentServicesByCA(services, ca)
	if len(matches) == 1 {
		return matches[0].DNSHostName, matches[0].Name, nil
	}
	if len(matches) > 1 {
		return "", "", fmt.Errorf("%w matching CA %q (%s); specify host explicitly", ErrAmbiguousCA, ca, FormatCAList(matches))
	}
	return "", "", fmt.Errorf("%w named %q (available: %s)", ErrNoEnrollmentServices, ca, FormatCAList(services))
}

// FormatCAList formats enrollment services as a comma-separated summary.
func FormatCAList(services []directory.EnrollmentService) string {
	var b strings.Builder
	for i, s := range services {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(s.Name)
		b.WriteString(" (")
		b.WriteString(s.DNSHostName)
		b.WriteByte(')')
	}
	return b.String()
}
