//go:build linux

package automount

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
)

// CheckRuntimeAuthority requires root in the host mount namespace, an
// installed systemd verifier, and a readable systemd manager inventory.
func CheckRuntimeAuthority(ctx context.Context) error {
	if ctx == nil {
		return errors.New("automount authority check requires context")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("check automount runtime authority: %w", err)
	}
	if os.Geteuid() != 0 {
		return errors.New("automount sync requires explicit root authority")
	}
	local, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		return fmt.Errorf("identify current mount namespace: %w", err)
	}
	host, err := os.Readlink("/proc/1/ns/mnt")
	if err != nil {
		return fmt.Errorf("identify host mount namespace: %w", err)
	}
	if local != host {
		return errors.New("automount sync requires the host mount namespace")
	}
	if _, lookPathErr := exec.LookPath("systemd-analyze"); lookPathErr != nil {
		return &operationError{"locate native systemd verifier", lookPathErr}
	}
	_, err = ReadSystemd(ctx)
	return err
}
