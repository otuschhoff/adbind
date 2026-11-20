package addns

// BootstrapMethod selects a source of control-plane DNS servers.
type BootstrapMethod string

// Supported sources for DNS bootstrap.
const (
	BootstrapExplicit BootstrapMethod = "explicit"
	BootstrapOS       BootstrapMethod = "os"
)
