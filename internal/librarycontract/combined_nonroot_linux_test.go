//go:build linux

package librarycontract

import (
	"os"
	"os/exec"
	"syscall"
)

func configureCombinedNonRoot(command *exec.Cmd, key string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	const unprivilegedID = 65534
	if err := os.Chown(key, unprivilegedID, unprivilegedID); err != nil {
		return err
	}
	if command != nil {
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: unprivilegedID, Gid: unprivilegedID, Groups: []uint32{}}}
	}
	return nil
}
