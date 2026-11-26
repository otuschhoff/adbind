package windowsjoin

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

// ErrUnqualified indicates that native mutation is blocked pending qualification.
var ErrUnqualified = errors.New("dedicated-account mutation on Windows is unavailable pending W20 native lifecycle qualification")

type primaryDomainInfo struct {
	role, flags       uint32
	flat, dns, forest *uint16
	guid              [16]byte
}

func boundedNativeName(pointer *uint16) (string, error) {
	if pointer == nil {
		return "", errors.New("no domain name returned by Windows")
	}
	var units []uint16
	const maxNameUnits uintptr = 256
	for index := range maxNameUnits {
		value := *(*uint16)(unsafe.Add(unsafe.Pointer(pointer), index*2))
		if value == 0 {
			if len(units) == 0 {
				return "", errors.New("empty domain name returned by Windows")
			}
			return windows.UTF16ToString(units), nil
		}
		units = append(units, value)
	}
	return "", errors.New("domain name returned by Windows exceeds its bound")
}

func localHostName(format uint32) (string, error) {
	var buffer [256]uint16
	length := uint32(len(buffer))
	if err := windows.GetComputerNameEx(format, &buffer[0], &length); err != nil {
		return "", fmt.Errorf("query computer name: %w", err)
	}
	if length == 0 || length >= uint32(len(buffer)) {
		return "", errors.New("host identity is unavailable from Windows")
	}
	return windows.UTF16ToString(buffer[:length]), nil
}

func hostNames(domain string) (_ string, _ string, err error) {
	var joinedName *uint16
	var status uint32
	if joinInfoErr := windows.NetGetJoinInformation(nil, &joinedName, &status); joinInfoErr != nil {
		return "", "", fmt.Errorf("query computer domain membership: %w", joinInfoErr)
	}
	defer func() { err = errors.Join(err, windows.NetApiBufferFree((*byte)(unsafe.Pointer(joinedName)))) }()
	if status != 3 {
		return "", "", errors.New("host must be joined to the explicitly selected AD DNS domain")
	}
	joined, err := boundedNativeName(joinedName)
	if err != nil {
		return "", "", err
	}
	api := windows.NewLazySystemDLL("netapi32.dll")
	var info *primaryDomainInfo
	code, _, _ := api.NewProc("DsRoleGetPrimaryDomainInformation").Call(0, 1, uintptr(unsafe.Pointer(&info)))
	if code != 0 {
		return "", "", fmt.Errorf("query computer primary domain role: %w", windows.Errno(code))
	}
	if info == nil {
		return "", "", errors.New("primary-domain information is unavailable from Windows")
	}
	freeMemory := api.NewProc("DsRoleFreeMemory")
	defer func() {
		// DsRoleFreeMemory has no return value.
		_, _, _ = freeMemory.Call(uintptr(unsafe.Pointer(info)))
	}()
	flat, flatErr := boundedNativeName(info.flat)
	dnsDomain, dnsErr := boundedNativeName(info.dns)
	if flatErr != nil || dnsErr != nil || info.role != 1 && info.role != 3 && info.role != 4 && info.role != 5 ||
		!strings.EqualFold(dnsDomain, domain) ||
		!strings.EqualFold(joined, flat) && !strings.EqualFold(joined, dnsDomain) {
		return "", "", errors.New("joined NetBIOS/DNS domain proof differs from the selected AD authority")
	}
	short, err := localHostName(windows.ComputerNamePhysicalNetBIOS)
	if err != nil {
		return "", "", err
	}
	dns, err := localHostName(windows.ComputerNamePhysicalDnsFullyQualified)
	if err != nil || !strings.HasSuffix(strings.ToLower(dns), "."+domain) {
		return "", "", errors.Join(errors.New("host DNS identity differs from selected AD domain"), err)
	}
	return short, dns, nil
}

// ValidateWindowsOptions validates join inputs against local Windows path constraints.
func ValidateWindowsOptions(o Options) (Plan, error) {
	short, err := localHostName(windows.ComputerNamePhysicalNetBIOS)
	if err != nil {
		return Plan{}, err
	}
	p, err := BuildPlan(o, short)
	if err != nil {
		return Plan{}, err
	}
	if err := validateJoinPaths(o); err != nil {
		return Plan{}, err
	}
	if o.DryRun {
		return p, nil
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return Plan{}, errors.New("dedicated keytab publication requires local elevation before authority input")
	}
	if _, _, err := hostNames(p.Domain); err != nil {
		return Plan{}, err
	}
	return p, nil
}

func validateJoinPaths(o Options) error {
	for _, path := range []string{o.Keytab, o.OwnershipRecord, o.CAFile} {
		if path == "" {
			continue
		}
		if err := windowsplatform.ValidateLocalPath(path); err != nil {
			return fmt.Errorf("validate join output path: %w", err)
		}
	}
	if o.Resume == "" && !strings.EqualFold(filepath.Dir(o.Keytab), filepath.Dir(o.OwnershipRecord)) {
		return errors.New("keytab and ownership record must share one private publication directory")
	}
	for _, path := range []string{o.Keytab, o.OwnershipRecord} {
		if path != "" && strings.HasPrefix(strings.ToLower(filepath.Base(path)), "w20-") {
			return errors.New("output names cannot use the reserved w20- operation namespace")
		}
	}
	return nil
}

// RunWindows remains gated before secret input or AD mutation until the native
// test-only qualification entry point has proven the complete lifecycle.
func RunWindows(ctx context.Context, opts Options, password []byte) (Result, error) {
	if err := RequireQualifiedWindows(); err != nil {
		return Result{}, err
	}
	return runNative(ctx, opts, password)
}

// RequireQualifiedWindows must run before validation, authority input or writes
// in the production CLI. Acknowledgements never bypass qualification.
func RequireQualifiedWindows() error {
	return ErrUnqualified
}

func runNative(ctx context.Context, o Options, password []byte) (_ Result, err error) {
	p, err := ValidateWindowsOptions(o)
	if err != nil || p.DryRun || len(password) == 0 {
		return Result{}, errors.Join(errors.New("validated live Windows options and secure authority input required"), err)
	}
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	short, dns, err := hostNames(p.Domain)
	if err != nil {
		return Result{}, err
	}
	store, err := openDiskStore(o, true)
	if err != nil {
		return Result{}, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	remote, err := connectAuthority(ctx, p, o.CAFile, short, dns, password)
	if err != nil {
		return Result{}, err
	}
	defer func() {
		if closeErr := remote.conn.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close LDAP authority connection: %w", closeErr))
		}
	}()
	if p.Mode == "resume" {
		_, candidate, err := store.Load(ctx, o.Resume)
		clear(candidate)
		if err != nil {
			return Result{}, err
		}
		return (Lifecycle{Remote: remote, Store: store}).Resume(ctx, p, o.Resume)
	}
	return (Lifecycle{Remote: remote, Store: store}).Run(ctx, p, o)
}
