package sspimachine

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/internal/windomain"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

type nativeProvider struct{}

func inspectNativeIdentity(opts Options) (_ Identity, err error) {
	expectedSID, err := verifyNativeServiceToken(opts.ServiceName)
	if err != nil {
		return Identity{}, err
	}
	membership, err := windomain.OpenJoinInformation()
	if err != nil {
		return Identity{}, fmt.Errorf("query SSPI host domain membership: %w", err)
	}
	defer func() { err = errors.Join(err, membership.Close()) }()
	if !membership.Joined() {
		return Identity{}, errors.New("SSPI machine transport requires an AD domain-joined host")
	}
	domain, err := inspectMachineDomain(opts.Domain)
	if err != nil {
		return Identity{}, err
	}
	var name [256]uint16
	length := uint32(len(name))
	if err := windows.GetComputerNameEx(0, &name[0], &length); err != nil {
		return Identity{}, fmt.Errorf("query SSPI computer account name: %w", err)
	}
	if length == 0 || length >= uint32(len(name)) {
		return Identity{}, errors.New("SSPI machine account name is invalid")
	}
	return Identity{Domain: opts.Domain, FlatDomain: domain, Computer: windows.UTF16ToString(name[:length]), ServiceSID: expectedSID}, nil
}

func inspectMachineDomain(expected string) (string, error) {
	domain, err := windomain.ReadPrimaryDomain(nativeString)
	if err != nil {
		if errors.Is(err, windomain.ErrNoDomainInfo) {
			return "", errors.New("SSPI domain API returned no machine membership")
		}
		if status, ok := errors.AsType[windows.Errno](err); ok {
			return "", nativeStatus("domain_identity", uintptr(status))
		}
		return "", fmt.Errorf("query SSPI machine role: %w", err)
	}
	if !domain.Joined() {
		return "", errors.New("SSPI machine role is not domain joined")
	}
	if domain.DNSErr != nil {
		return "", domain.DNSErr
	}
	if domain.FlatErr != nil {
		return "", domain.FlatErr
	}
	if !strings.EqualFold(domain.DNS, expected) || domain.Flat == "" {
		return "", errors.New("SSPI machine domain differs from the configured authority")
	}
	return domain.Flat, nil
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
