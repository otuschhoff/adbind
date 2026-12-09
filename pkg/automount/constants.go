package automount

import "github.com/otuschhoff/adbind/ad/schema"

const (
	attrObjectClass = schema.AttrObjectClass
	attrUSNChanged  = "uSNChanged"

	statusRecoveryRequired = "recovery_required"
	statusDegraded         = "degraded"
	statusClean            = "clean"

	unitLoadLoaded   = "loaded"
	unitLoadNotFound = "not-found"
	unitStateActive  = "active"
	unitStateInact   = "inactive"
	unitStateFailed  = "failed"

	unitSuffixAutomount = ".automount"
	unitSuffixMount     = ".mount"

	pathProcMountInfo = "/proc/self/mountinfo"
	pathEtcFstab      = "/etc/fstab"

	modeDirPublic  = 0o755
	modeFilePublic = 0o644
	modeFileSecret = 0o600
	modePermMask   = 0o7777
)
