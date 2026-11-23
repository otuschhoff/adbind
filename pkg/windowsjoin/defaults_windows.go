package windowsjoin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func hostDNSDomain() (string, error) {
	var buffer [256]uint16
	length := uint32(len(buffer))
	if err := windows.GetComputerNameEx(windows.ComputerNamePhysicalDnsDomain, &buffer[0], &length); err != nil {
		return "", fmt.Errorf("query physical DNS domain: %w", err)
	}
	if length >= uint32(len(buffer)) {
		return "", errors.New("host DNS domain returned by Windows exceeds its bound")
	}
	return windows.UTF16ToString(buffer[:length]), nil
}

// DefaultWindowsJoinPaths keeps provisioning inputs separate from managed
// service credentials. One explicit output anchors the other beside it.
func DefaultWindowsJoinPaths(o Options) (string, string, error) {
	keytab, ownership := o.Keytab, o.OwnershipRecord
	if o.Resume == "" && keytab == "" && ownership != "" {
		keytab = filepath.Join(filepath.Dir(ownership), "adbind.keytab")
	}
	if ownership == "" && keytab != "" {
		ownership = filepath.Join(filepath.Dir(keytab), "ownership.json")
	}
	if ownership == "" || o.Resume == "" && keytab == "" {
		data, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
		if err != nil {
			return "", "", fmt.Errorf("locate ProgramData for Windows provisioning: %w", err)
		}
		if err := windowsplatform.ValidateLocalPath(data); err != nil {
			return "", "", fmt.Errorf("check ProgramData provisioning path: %w", err)
		}
		root := filepath.Join(data, "adbind-provisioning", "secrets")
		ownership = filepath.Join(root, "ownership.json")
		if o.Resume == "" {
			keytab = filepath.Join(root, "adbind.keytab")
		}
	}
	return keytab, ownership, nil
}

// ResolveWindowsOptions performs only local discovery, optional DNS SRV reads
// and non-secret prompts. The production caller must enforce its live gate first.
func ResolveWindowsOptions(ctx context.Context, o Options, prompt func(string) (string, error)) (Options, error) {
	return resolveOptions(ctx, o, optionSources{
		domain: hostDNSDomain,
		short: func() (string, error) {
			return localHostName(windows.ComputerNamePhysicalNetBIOS)
		},
		paths: DefaultWindowsJoinPaths,
		server: func(ctx context.Context, domain string) (string, error) {
			return discoverServer(ctx, domain, net.DefaultResolver.LookupSRV)
		},
		prompt: func(label string) (string, error) {
			if err := ctx.Err(); err != nil {
				return "", fmt.Errorf("prompt for Windows join options: %w", err)
			}
			if prompt == nil {
				return "", errors.New("missing domain/username requires an interactive prompt or explicit flags")
			}
			return prompt(label)
		},
	})
}
