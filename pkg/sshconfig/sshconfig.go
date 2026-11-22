package sshconfig

import "fmt"

// ConfigureKerberosGSSAPI returns an error without editing SSH configuration.
//
// Deprecated: configure explicit host_integration.ssh ownership instead.
func ConfigureKerberosGSSAPI() error {
	return fmt.Errorf("unowned SSH writes disabled; configure host_integration.ssh")
}
