package keytabutil

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

// JoinPending records the durable recovery directory for an incomplete join or SPN publication.
type JoinPending struct {
	Version           int    `json:"version"`
	RecoveryDirectory string `json:"recovery_directory"`
}

// JoinPendingPath returns the pending-publication marker path adjacent to a keytab.
func JoinPendingPath(keytabPath string) string { return keytabPath + ".join-pending.json" }

// CheckJoinPending rejects use of a keytab while an adjacent recovery marker is present.
func CheckJoinPending(keytabPath string) error {
	if keytabPath == "" {
		return errors.New("pending join marker check requires a keytab path")
	}
	path, err := filepath.Abs(JoinPendingPath(keytabPath))
	if err != nil {
		return fmt.Errorf("resolve pending join marker path: %w", err)
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect pending join marker: %w", err)
	}
	body, readErr := netutil.ReadRootControlledFile(path, maxJoinMetadataBytes)
	if readErr != nil {
		return fmt.Errorf("unsafe pending join marker; refuse machine startup: %w", readErr)
	}
	var pending JoinPending
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&pending); err != nil {
		return errors.New("invalid pending join marker; refuse machine startup")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("invalid pending join marker; refuse machine startup")
	}
	if pending.Version != 1 || !filepath.IsAbs(pending.RecoveryDirectory) ||
		strings.IndexFunc(pending.RecoveryDirectory, unicode.IsControl) >= 0 {
		return errors.New("invalid pending join marker; refuse machine startup")
	}
	return fmt.Errorf("incomplete join/SPN publication: recovery_required; inspect %s/journal.json before startup or another mutation", pending.RecoveryDirectory)
}
