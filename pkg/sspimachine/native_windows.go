package sspimachine

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

var domainRoleAPI = newDomainRoleAPI()

type domainRoleProcedures struct {
	query *windows.LazyProc
	free  *windows.LazyProc
}

func newDomainRoleAPI() domainRoleProcedures {
	dll := windows.NewLazySystemDLL("netapi32.dll")
	return domainRoleProcedures{
		query: dll.NewProc("DsRoleGetPrimaryDomainInformation"),
		free:  dll.NewProc("DsRoleFreeMemory"),
	}
}

type primaryDomain struct {
	role, flags       uint32
	flat, dns, forest *uint16
	guid              windows.GUID
}

type nativeProvider struct{}

func inspectNativeIdentity(opts Options) (_ Identity, err error) {
	expectedSID, err := verifyNativeServiceToken(opts.ServiceName)
	if err != nil {
		return Identity{}, err
	}
	var joinedName *uint16
	var joinStatus uint32
	if joinInfoErr := windows.NetGetJoinInformation(nil, &joinedName, &joinStatus); joinInfoErr != nil {
		return Identity{}, fmt.Errorf("query SSPI host domain membership: %w", joinInfoErr)
	}
	defer func() { err = errors.Join(err, windows.NetApiBufferFree((*byte)(unsafe.Pointer(joinedName)))) }()
	if joinStatus != 3 {
		return Identity{}, errors.New("SSPI machine transport requires an AD domain-joined host")
	}
	var domain *primaryDomain
	result, _, _ := domainRoleAPI.query.Call(0, 1, uintptr(unsafe.Pointer(&domain)))
	if domainIdentityErr := nativeStatus("domain_identity", result); domainIdentityErr != nil {
		return Identity{}, domainIdentityErr
	}
	if domain == nil {
		return Identity{}, errors.New("SSPI domain API returned no machine membership")
	}
	defer func() {
		// DsRoleFreeMemory has no return value.
		_, _, _ = domainRoleAPI.free.Call(uintptr(unsafe.Pointer(domain)))
	}()
	if domain.role != 1 && domain.role != 3 && domain.role != 4 && domain.role != 5 {
		return Identity{}, errors.New("SSPI machine role is not domain joined")
	}
	dns, err := nativeString(domain.dns)
	if err != nil {
		return Identity{}, err
	}
	flat, err := nativeString(domain.flat)
	if err != nil {
		return Identity{}, err
	}
	if !strings.EqualFold(dns, opts.Domain) || flat == "" {
		return Identity{}, errors.New("SSPI machine domain differs from the configured authority")
	}
	var name [256]uint16
	length := uint32(len(name))
	if err := windows.GetComputerNameEx(0, &name[0], &length); err != nil {
		return Identity{}, fmt.Errorf("query SSPI computer account name: %w", err)
	}
	if length == 0 || length >= uint32(len(name)) {
		return Identity{}, errors.New("SSPI machine account name is invalid")
	}
	return Identity{Domain: opts.Domain, FlatDomain: flat, Computer: windows.UTF16ToString(name[:length]), ServiceSID: expectedSID}, nil
}

func verifyNativeServiceToken(name string) (string, error) {
	expectedSID, err := windowsplatform.ServiceSID(name)
	if err != nil {
		return "", fmt.Errorf("resolve SSPI service SID: %w", err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("read SSPI process token user: %w", err)
	}
	if user.User.Sid.String() != expectedSID {
		return "", errors.New("SSPI requires the actual virtual service account; interactive or LocalSystem credentials are not machine proof")
	}
	var impersonation windows.Token
	err = windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &impersonation)
	if err == nil {
		return "", errors.Join(errors.New("SSPI acquisition refuses thread impersonation"), impersonation.Close())
	}
	if !errors.Is(err, windows.ERROR_NO_TOKEN) {
		return "", fmt.Errorf("check SSPI thread impersonation token: %w", err)
	}
	return expectedSID, nil
}

func (nativeProvider) acquire(ctx context.Context, opts Options) (*nativeSession, Identity, error) {
	if validateErr := validateOptions(opts); validateErr != nil {
		return nil, Identity{}, validateErr
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return nil, Identity{}, fmt.Errorf("start native SSPI machine credential acquisition: %w", contextErr)
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	identity, err := inspectNativeIdentity(opts)
	if err != nil {
		return nil, Identity{}, err
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return nil, Identity{}, fmt.Errorf("acquire native SSPI session after identity check: %w", contextErr)
	}
	owner, err := acquireNativeSession(ctx)
	if err != nil {
		return nil, Identity{}, err
	}
	return owner, identity, nil
}
