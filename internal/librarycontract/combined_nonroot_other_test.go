//go:build !linux

package librarycontract

import "os/exec"

func configureCombinedNonRoot(*exec.Cmd, string) error { return nil }
