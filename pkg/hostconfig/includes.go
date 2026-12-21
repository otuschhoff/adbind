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

const sshReloadTimeout = 5 * time.Second

func validateInclude(parent, include string, ssh bool) error {
	body, _, _, _, err := readFile(parent)
	if err != nil {
		return err
	}
	for line := range strings.SplitSeq(string(body), "\n") {
		active, _, _ := strings.Cut(line, "#")
		fields := strings.Fields(active)
		if ssh && len(fields) > 0 && sshSection(fields[0]) {
			break
		}
		if len(fields) < 2 {
			continue
		}
		if matchesInclude(fields, include, ssh) {
			return nil
		}
	}
	return fmt.Errorf("administrator must enable the owned include %s in %s", include, parent)
}

func sshSection(directive string) bool {
	return strings.EqualFold(directive, "host") || strings.EqualFold(directive, "match")
}

func matchesInclude(fields []string, include string, ssh bool) bool {
	if !ssh {
		switch fields[0] {
		case "includedir":
			return filepath.Clean(fields[1]) == filepath.Dir(include)
		case "include":
			return filepath.Clean(fields[1]) == include
		default:
			return false
		}
	}
	if !strings.EqualFold(fields[0], "include") {
		return false
	}
	for _, pattern := range fields[1:] {
		matches, err := filepath.Match(pattern, include)
		if err == nil && matches {
			return true
		}
	}
	return false
}

// ValidateAndReloadSSH validates sshd configuration and reloads the SSH service.
func ValidateAndReloadSSH(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, sshReloadTimeout)
	defer cancel()
	validate := exec.CommandContext(ctx, "sshd", "-t")
	if validate.Err != nil {
		return errors.New("SSH integration requires sshd")
	}
	if validationErr := validate.Run(); validationErr != nil {
		return fmt.Errorf("SSH configuration validation failed: %w", validationErr)
	}
	reload := exec.CommandContext(ctx, "systemctl", "reload", "ssh.service")
	if reload.Err != nil {
		return errors.New("SSH integration requires systemctl")
	}
	if err := reload.Run(); err != nil {
		return fmt.Errorf("SSH reload failed: %w", err)
	}
	return nil
}
