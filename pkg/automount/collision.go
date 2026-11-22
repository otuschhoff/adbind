package automount

import "context"

// Inspection limits bound the manager inventory, filesystem entries, and
// number of unit search paths considered by collision checks.
const (
	MaxInspectionUnits   = 32768
	MaxInspectionEntries = 100000
	MaxUnitPaths         = 64
)

// SystemdUnit records a mount or automount unit's target, load state, and file
// origins for collision checking.
type SystemdUnit struct {
	Name, Where, LoadState, FragmentPath string
	DropInPaths                          []string
}

// SystemdView holds the manager's unit search paths and mount-related inventory.
type SystemdView struct {
	UnitPaths []string
	Units     []SystemdUnit
}

// ReadOnlySystemd exposes inspection only, deliberately no manager mutations.
type ReadOnlySystemd interface {
	Inspect(context.Context) (*SystemdView, error)
}

// SystemdReadFunc adapts a read-only inventory function to ReadOnlySystemd.
type SystemdReadFunc func(context.Context) (*SystemdView, error)

// Inspect delegates to the wrapped function with the supplied context.
func (f SystemdReadFunc) Inspect(ctx context.Context) (*SystemdView, error) { return f(ctx) }

// Ownership must come from the verified private manifest. Headers,
// desired bytes and unit names do not establish ownership. Files and links
// are exact absolute publication paths with their previously published values.
type Ownership struct {
	Files map[string][32]byte
	Links map[string]string
}

// CollisionChecker checks desired units against manager and filesystem state
// without modifying either.
type CollisionChecker struct {
	Systemd ReadOnlySystemd
	// Empty means UnitDirectory. An override is for isolated filesystem tests,
	// not a configurable production publication directory.
	UnitDirectory string
	retiring      map[string]bool
}
