package automount

import "context"

const MaxInspectionUnits = 32768
const MaxInspectionEntries = 100000
const MaxUnitPaths = 64

type SystemdUnit struct {
	Name, Where, LoadState, FragmentPath string
	DropInPaths                          []string
}

type SystemdView struct {
	UnitPaths []string
	Units     []SystemdUnit
}

// ReadOnlySystemd exposes inspection only, deliberately no manager mutations.
type ReadOnlySystemd interface {
	Inspect(context.Context) (*SystemdView, error)
}

type SystemdReadFunc func(context.Context) (*SystemdView, error)

func (f SystemdReadFunc) Inspect(ctx context.Context) (*SystemdView, error) { return f(ctx) }

// Ownership must come from the future verified private manifest. Headers,
// desired bytes and unit names do not establish ownership. Files and links
// are exact absolute publication paths with their previously published values.
type Ownership struct {
	Files map[string][32]byte
	Links map[string]string
}

type CollisionChecker struct {
	Systemd ReadOnlySystemd
	// Empty means UnitDirectory. An override is for isolated filesystem tests,
	// not a configurable production publication directory.
	UnitDirectory string
	retiring      map[string]bool
}
