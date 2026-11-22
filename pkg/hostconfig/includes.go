//go:build !windows

package hostconfig

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ValidateIncludes verifies that enabled parent configurations include the files managed by adbind.
func ValidateIncludes(policy Policy) error {
	policy = policy.WithDefaults()
	if policy.Kerberos {
		if err := validateInclude("/etc/krb5.conf", policy.KerberosInclude, false); err != nil {
			return err
		}
	}
	if policy.SSH {
		if err := validateInclude("/etc/ssh/ssh_config", policy.SSHClientInclude, true); err != nil {
			return err
		}
		if err := validateInclude("/etc/ssh/sshd_config", policy.SSHServerInclude, true); err != nil {
			return err
		}
	}
	return nil
}

func validateInclude(parent, include string, ssh bool) error {
	body, _, _, _, err := readFile(parent)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(strings.SplitN(line, "#", 2)[0])
		if ssh && len(fields) > 0 && (strings.EqualFold(fields[0], "host") || strings.EqualFold(fields[0], "match")) {
			break
		}
		if len(fields) < 2 {
			continue
		}
		if ssh && strings.EqualFold(fields[0], "include") {
			for _, pattern := range fields[1:] {
				if matches, _ := filepath.Match(pattern, include); matches {
					return nil
				}
			}
		}
		if !ssh && ((fields[0] == "includedir" && filepath.Clean(fields[1]) == filepath.Dir(include)) || (fields[0] == "include" && filepath.Clean(fields[1]) == include)) {
			return nil
		}
	}
	return fmt.Errorf("administrator must enable the owned include %s in %s", include, parent)
}

// ValidateAndReloadSSH validates sshd configuration and reloads the SSH service.
func ValidateAndReloadSSH(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		return errors.New("SSH integration requires sshd")
	}
	if validationErr := exec.CommandContext(ctx, sshd, "-t").Run(); validationErr != nil {
		return fmt.Errorf("SSH configuration validation failed: %w", validationErr)
	}
	control, err := exec.LookPath("systemctl")
	if err != nil {
		return errors.New("SSH integration requires systemctl")
	}
	if err := exec.CommandContext(ctx, control, "reload", "ssh.service").Run(); err != nil {
		return fmt.Errorf("SSH reload failed: %w", err)
	}
	return nil
}
