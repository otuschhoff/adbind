//go:build !linux && !darwin && !windows

package hostinfo

func platformHostname() (string, error) {
	return "", ErrHostDomainUnavailable
}

func platformDomain() (string, error) {
	return "", ErrHostDomainUnavailable
}
