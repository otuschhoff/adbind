package sshconfig

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	defaultSSHDConfigPath = "/etc/ssh/sshd_config"
	defaultSSHConfigPath  = "/etc/ssh/ssh_config"
)

// ConfigureKerberosGSSAPI enables Kerberos/GSSAPI SSH settings when AD Kerberos is usable.
//
// It edits:
//   - /etc/ssh/sshd_config
//   - /etc/ssh/ssh_config
//
// Then runs `sshd -t` and, if successful, reloads `ssh.service` via systemctl.
func ConfigureKerberosGSSAPI() error {
	sshdOld, sshdNew, sshdChanged, sshdMode, err := computeNewFile(defaultSSHDConfigPath, renderSSHDConfig)
	if err != nil {
		return fmt.Errorf("sshd_config update failed: %w", err)
	}

	sshOld, sshNew, sshChanged, sshMode, err := computeNewFile(defaultSSHConfigPath, renderSSHConfig)
	if err != nil {
		return fmt.Errorf("ssh_config update failed: %w", err)
	}

	if !sshdChanged && !sshChanged {
		return nil
	}

	// Write changes first; if validation fails, roll back.
	if sshdChanged {
		if err := writeFileAtomic(defaultSSHDConfigPath, sshdNew, sshdMode); err != nil {
			return fmt.Errorf("write sshd_config failed: %w", err)
		}
	}
	if sshChanged {
		if err := writeFileAtomic(defaultSSHConfigPath, sshNew, sshMode); err != nil {
			if sshdChanged {
				_ = writeFileAtomic(defaultSSHDConfigPath, sshdOld, sshdMode)
			}
			return fmt.Errorf("write ssh_config failed: %w", err)
		}
	}

	if err := runSSHDConfigTest(); err != nil {
		// Roll back best-effort.
		if sshdChanged {
			_ = writeFileAtomic(defaultSSHDConfigPath, sshdOld, sshdMode)
		}
		if sshChanged {
			_ = writeFileAtomic(defaultSSHConfigPath, sshOld, sshMode)
		}
		return err
	}

	if err := reloadSSHService(); err != nil {
		return err
	}

	return nil
}

func computeNewFile(path string, render func(string) (string, bool)) (oldContent, newContent []byte, changed bool, mode os.FileMode, err error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, false, 0, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, nil, false, 0, err
	}
	out, changed := render(string(body))
	return body, []byte(out), changed, fi.Mode(), nil
}

func writeFileAtomic(path string, body []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	tmpPath := filepath.Join(dir, "."+base+".adbind.tmp")

	if err := os.WriteFile(tmpPath, body, mode); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func runSSHDConfigTest() error {
	sshdPath, err := exec.LookPath("sshd")
	if err != nil {
		return fmt.Errorf("sshd -t skipped: sshd not found in PATH")
	}
	cmd := exec.Command(sshdPath, "-t")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		s := strings.TrimSpace(stderr.String())
		if s == "" {
			s = err.Error()
		}
		return fmt.Errorf("sshd -t failed: %s", s)
	}
	return nil
}

func reloadSSHService() error {
	systemctlPath, err := exec.LookPath("systemctl")
	if err != nil {
		return fmt.Errorf("ssh.service reload skipped: systemctl not found in PATH")
	}
	cmd := exec.Command(systemctlPath, "reload", "ssh.service")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		s := strings.TrimSpace(stderr.String())
		if s == "" {
			s = err.Error()
		}
		return fmt.Errorf("failed to reload ssh.service: %s", s)
	}
	return nil
}
