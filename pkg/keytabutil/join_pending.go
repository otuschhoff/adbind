package keytabutil

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

type JoinPending struct {
	Version           int    `json:"version"`
	RecoveryDirectory string `json:"recovery_directory"`
}

func JoinPendingPath(keytabPath string) string { return keytabPath + ".join-pending.json" }

func CheckJoinPending(keytabPath string) error {
	path, err := filepath.Abs(JoinPendingPath(keytabPath))
	if err != nil {
		return err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	body, err := netutil.ReadRootControlledFile(path, 16<<10)
	if err != nil {
		return fmt.Errorf("unsafe pending join marker; refuse machine startup: %w", err)
	}
	var pending JoinPending
	if err := json.Unmarshal(body, &pending); err != nil || pending.Version != 1 ||
		!filepath.IsAbs(pending.RecoveryDirectory) {
		return errors.New("invalid pending join marker; refuse machine startup")
	}
	return fmt.Errorf("incomplete join/SPN publication: recovery_required; inspect %s/journal.json before startup or another mutation", pending.RecoveryDirectory)
}
