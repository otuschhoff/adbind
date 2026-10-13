//go:build linux

package automount

import (
	"context"
	"errors"
	"os"
	"os/exec"
)

// The initial runtime qualification requires the host mount namespace.
// Namespace-remapped service installations need separate live qualification.
func CheckRuntimeAuthority(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return errors.New("automount sync requires explicit root authority")
	}
	local, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		return err
	}
	host, err := os.Readlink("/proc/1/ns/mnt")
	if err != nil {
		return err
	}
	if local != host {
		return errors.New("automount sync requires the host mount namespace")
	}
	if _, err := exec.LookPath("systemd-analyze"); err != nil {
		return &operationError{"locate native systemd verifier", err}
	}
	_, err = ReadSystemd(ctx)
	return err
}
