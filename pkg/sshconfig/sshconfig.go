package sshconfig

import "fmt"

// Deprecated: configure explicit host_integration.ssh ownership instead.
func ConfigureKerberosGSSAPI() error {
	return fmt.Errorf("unowned SSH writes disabled; configure host_integration.ssh")
}
