//go:build linux

package automount

const (
	pathProcMountInfo = "/proc/self/mountinfo"
	pathEtcFstab      = "/etc/fstab"
)
