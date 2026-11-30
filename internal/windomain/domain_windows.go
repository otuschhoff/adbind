// Package windomain owns Windows domain membership query buffers.
package windomain

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

type nativePrimaryDomain struct {
	role, flags       uint32
	flat, dns, forest *uint16
	guid              windows.GUID
}

// JoinInformation owns the name buffer returned by NetGetJoinInformation.
type JoinInformation struct {
	name   *uint16
	status uint32
}

// OpenJoinInformation queries local join status. The caller must close the result.
func OpenJoinInformation() (*JoinInformation, error) {
	info := new(JoinInformation)
	if err := windows.NetGetJoinInformation(nil, &info.name, &info.status); err != nil {
		return nil, fmt.Errorf("read Windows join information: %w", err)
	}
	return info, nil
}

// Joined reports whether Windows identifies the machine as domain joined.
func (i *JoinInformation) Joined() bool { return i.status == 3 }

// DecodeName invokes decode while the name is live. The decoder must not retain
// the pointer.
func (i *JoinInformation) DecodeName(decode func(*uint16) (string, error)) (string, error) {
	name, err := decode(i.name)
	if err != nil {
		return "", fmt.Errorf("decode Windows join name: %w", err)
	}
	return name, nil
}

// Close releases the native name buffer at most once.
func (i *JoinInformation) Close() error {
	if i.name == nil {
		return nil
	}
	name := i.name
	i.name = nil
	// #nosec G103 -- NetApiBufferFree takes the original allocation address, typed as *byte by x/sys.
	if err := windows.NetApiBufferFree((*byte)(unsafe.Pointer(name))); err != nil {
		return fmt.Errorf("free Windows join name: %w", err)
	}
	return nil
}

// PrimaryDomain contains the copied results and per-name decoding failures.
type PrimaryDomain struct {
	Role            uint32
	Flat, DNS       string
	FlatErr, DNSErr error
}

// Joined reports whether the primary domain role denotes a domain member.
func (d PrimaryDomain) Joined() bool {
	switch d.Role {
	case 1, 3, 4, 5:
		return true
	default:
		return false
	}
}

// ErrNoDomainInfo indicates a successful native call that returned no buffer.
var ErrNoDomainInfo = errors.New("primary-domain information is unavailable from Windows")

// ReadPrimaryDomain queries the local machine. decode runs while the native
// buffer is valid and must return an owned string without retaining its pointer.
func ReadPrimaryDomain(decode func(*uint16) (string, error)) (PrimaryDomain, error) {
	api := windows.NewLazySystemDLL("netapi32.dll")
	query := api.NewProc("DsRoleGetPrimaryDomainInformation")
	free := api.NewProc("DsRoleFreeMemory")
	if err := free.Find(); err != nil {
		return PrimaryDomain{}, fmt.Errorf("resolve DsRoleFreeMemory: %w", err)
	}
	if err := query.Find(); err != nil {
		return PrimaryDomain{}, fmt.Errorf("resolve DsRoleGetPrimaryDomainInformation: %w", err)
	}
	const primaryDomainInfoBasic = 1
	var buffer *nativePrimaryDomain
	// #nosec G103 -- DsRoleGetPrimaryDomainInformation writes one OS-owned buffer pointer during the call.
	status, _, _ := query.Call(0, primaryDomainInfoBasic, uintptr(unsafe.Pointer(&buffer)))
	if status != 0 {
		return PrimaryDomain{}, fmt.Errorf("query primary domain information: %w", windows.Errno(status))
	}
	if buffer == nil {
		return PrimaryDomain{}, ErrNoDomainInfo
	}
	defer func() {
		// #nosec G103 -- DsRoleFreeMemory releases the original buffer after its names have been copied.
		_, _, _ = free.Call(uintptr(unsafe.Pointer(buffer)))
	}()
	return copyPrimaryDomain(buffer, decode), nil
}

func copyPrimaryDomain(buffer *nativePrimaryDomain, decode func(*uint16) (string, error)) PrimaryDomain {
	domain := PrimaryDomain{Role: buffer.role}
	if domain.Joined() {
		domain.DNS, domain.DNSErr = decode(buffer.dns)
		if domain.DNSErr == nil {
			domain.Flat, domain.FlatErr = decode(buffer.flat)
		}
	}
	return domain
}
