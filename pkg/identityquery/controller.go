package identityquery

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// ControllerInfo contains observed directory facts, not NETLOGON health or
// assumed GC/KDC/writable/time-service capabilities.
type ControllerInfo struct {
	Hostname, Domain, Forest, DomainGUID string
	Address                              netip.Addr
	ServerSite                           string
}

type controllerBackend interface {
	GetQueryController() (ControllerInfo, error)
}

// Controller returns validated controller facts for a selected domain, not a
// health check. It returns Unsupported if the backend cannot supply the facts.
func (s *Service) Controller(ctx context.Context, selector string) (ControllerInfo, error) {
	var out queryResult[ControllerInfo]
	err := out.execute(ctx, s, func(view session) (ControllerInfo, error) {
		index, err := s.selectDomain(selector)
		if err != nil {
			return ControllerInfo{}, err
		}
		provider, ok := view.backends[index].(controllerBackend)
		if !ok {
			return ControllerInfo{}, failure(Unsupported, errors.New("directory controller facts are unavailable"))
		}
		info, err := provider.GetQueryController()
		if err != nil {
			return ControllerInfo{}, fmt.Errorf("read domain controller metadata: %w", err)
		}
		if !strings.EqualFold(info.Domain, s.scopes[index].DNSName) ||
			!validDNSName(info.Hostname) || !validDNSName(info.Domain) || !validDNSName(info.Forest) ||
			!info.Address.IsValid() || info.Address.IsUnspecified() || info.Address.IsMulticast() ||
			!validGUID(info.DomainGUID) || strings.ContainsAny(info.ServerSite, "\x00\r\n") {
			return ControllerInfo{}, failure(InvalidMapping, errors.New("incomplete or inconsistent directory controller facts"))
		}
		return info, nil
	})
	return out.value, err
}

func validDNSName(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !validDNSLabel(label) {
			return false
		}
	}
	return true
}

func validDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, char := range label {
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9', char == '-':
		default:
			return false
		}
	}
	return true
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func validGUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	nonZero := false
	for i := range 36 {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		b := value[i]
		if !isHexDigit(b) {
			return false
		}
		nonZero = nonZero || b != '0'
	}
	return nonZero
}
