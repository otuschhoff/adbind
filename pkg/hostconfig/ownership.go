//go:build !windows

package hostconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// ErrConflict reports that a managed host file no longer matches journaled ownership state.
var ErrConflict = errors.New("host configuration changed outside adbind ownership")

type record struct {
	Path          string
	Original      []byte
	Exists        bool
	Mode          os.FileMode
	UID           int
	GID           int
	Applied       []byte
	Pending       []byte
	PendingExists bool
}

type journal struct {
	Version int
	Records []record
}

// Manager journals and rolls back a set of owned host configuration files.
type Manager struct {
	mu       sync.Mutex
	dir      string
	lock     *os.File
	state    journal
	closed   bool
	recovery bool
	publish  func(string, []byte, os.FileMode, int, int) error
}

// Open acquires the host ownership journal lock and completes any pending recovery.
func Open(dir string) (*Manager, error) {
	if !filepath.IsAbs(dir) {
		return nil, errors.New("host journal directory must be absolute")
	}
	if err := os.MkdirAll(dir, journalDirMode); err != nil {
		return nil, fmt.Errorf("create host ownership journal directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != journalDirMode {
		return nil, errors.New("host journal directory must be a private regular directory")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() {
		return nil, errors.New("host journal directory has unexpected owner")
	}
	fd, err := syscall.Open(filepath.Join(dir, "lock"), syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(journalFileMode))
	if err != nil {
		return nil, fmt.Errorf("open host ownership lock: %w", err)
	}
	lock := os.NewFile(uintptr(fd), "host configuration lock")
	if lockErr := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); lockErr != nil {
		return nil, errors.Join(errors.New("host configuration is owned by another process"), lock.Close())
	}
	manager := &Manager{dir: dir, lock: lock, state: journal{Version: 1}, publish: atomicWrite}
	body, _, _, _, err := readFile(filepath.Join(dir, "journal.json"))
	if err == nil {
		if err = json.Unmarshal(body, &manager.state); err == nil {
			err = manager.validateJournal()
		}
	} else if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err == nil {
		manager.recovery = true
		err = manager.restoreLocked()
		manager.recovery = false
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("host ownership recovery failed: %w", err), lock.Close())
	}
	return manager, nil
}

func (manager *Manager) validateJournal() error {
	if manager.state.Version != 1 || len(manager.state.Records) > maxJournalRecords {
		return errors.New("invalid host journal schema or size")
	}
	seen := make(map[string]bool, len(manager.state.Records))
	for _, entry := range manager.state.Records {
		if !filepath.IsAbs(entry.Path) || filepath.Clean(entry.Path) != entry.Path || seen[entry.Path] || len(entry.Original) > maxFileBytes || len(entry.Applied) > maxFileBytes || len(entry.Pending) > maxFileBytes || entry.Mode.Perm() != entry.Mode || entry.UID < 0 || entry.GID < 0 {
			return errors.New("invalid host journal record")
		}
		seen[entry.Path] = true
	}
	return nil
}

// Apply atomically publishes a host configuration plan with journaled rollback.
func (manager *Manager) Apply(changes []Change) error {
	return manager.ApplyValidated(changes, nil)
}

// ApplyValidated publishes a plan and rolls it back if post-publication validation fails.
func (manager *Manager) ApplyValidated(changes []Change, validate func() error) error {
	if manager == nil {
		return errors.New("host owner is nil")
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return errors.New("host owner is closed")
	}
	if len(changes) > maxJournalRecords {
		return errors.New("too many host configuration files")
	}
	previous := append([]record(nil), manager.state.Records...)
	changed := false
	if err := validateChanges(changes); err != nil {
		return err
	}
	for _, change := range changes {
		applied, err := manager.applyChange(change, len(previous))
		if err != nil {
			return manager.rollback(previous, err)
		}
		changed = changed || applied
	}
	if changed && validate != nil {
		if err := validate(); err != nil {
			return manager.rollback(previous, err)
		}
	}
	return nil
}

func validateChanges(changes []Change) error {
	seen := make(map[string]bool, len(changes))
	for _, change := range changes {
		if !filepath.IsAbs(change.Path) || filepath.Clean(change.Path) != change.Path || seen[change.Path] || len(change.Content) > maxFileBytes || change.Mode.Perm() != change.Mode || change.Mode&groupOtherWriteMask != 0 {
			return errors.New("invalid host configuration plan")
		}
		seen[change.Path] = true
	}
	return nil
}

func fileSnapshotMatches(exists bool, content []byte, mode os.FileMode, uid, gid int, expected []byte, expectedMode os.FileMode, expectedUID, expectedGID int) bool {
	return exists && bytes.Equal(content, expected) && mode == expectedMode && uid == expectedUID && gid == expectedGID
}

func (manager *Manager) applyChange(change Change, previousCount int) (bool, error) {
	index := manager.index(change.Path)
	content, mode, uid, gid, err := readFile(change.Path)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if index < 0 {
		baseline, err := newBaseline(change, record{Path: change.Path, Original: content, Exists: exists, Mode: mode, UID: uid, GID: gid})
		if err != nil {
			return false, err
		}
		manager.state.Records = append(manager.state.Records, baseline)
		index = len(manager.state.Records) - 1
		mode, uid, gid = baseline.Mode, baseline.UID, baseline.GID
	} else if prev := manager.state.Records[index]; !fileSnapshotMatches(exists, content, mode, uid, gid, prev.Applied, prev.Mode, prev.UID, prev.GID) {
		return false, fmt.Errorf("%w: %s", ErrConflict, change.Path)
	}
	entry := &manager.state.Records[index]
	if exists && bytes.Equal(content, change.Content) && previousCount > index {
		return false, nil
	}
	entry.Pending, entry.PendingExists = append([]byte(nil), change.Content...), true
	if err := manager.save(); err != nil {
		return false, err
	}
	current, currentMode, currentUID, currentGID, readErr := readFile(change.Path)
	if exists && (readErr != nil || !fileSnapshotMatches(true, current, currentMode, currentUID, currentGID, content, mode, uid, gid)) {
		return false, fmt.Errorf("%w: %s", ErrConflict, change.Path)
	}
	if !exists && !errors.Is(readErr, os.ErrNotExist) {
		return false, fmt.Errorf("%w: %s", ErrConflict, change.Path)
	}
	if err := manager.publish(entry.Path, entry.Pending, entry.Mode, entry.UID, entry.GID); err != nil {
		return false, err
	}
	entry.Applied, entry.Pending, entry.PendingExists = entry.Pending, nil, false
	return true, manager.save()
}

func newBaseline(change Change, baseline record) (record, error) {
	if len(baseline.Original) > maxFileBytes {
		return record{}, errors.New("host baseline exceeds supported file size")
	}
	if baseline.Exists && change.Exclusive {
		return record{}, fmt.Errorf("%w: owned include already exists: %s", ErrConflict, change.Path)
	}
	if !baseline.Exists {
		baseline.Mode, baseline.UID, baseline.GID = change.Mode, os.Geteuid(), os.Getegid()
	}
	if baseline.Mode&0o022 != 0 {
		return record{}, errors.New("host file is writable by group or others")
	}
	return baseline, nil
}

// Baseline returns the original content for a managed path, or its current content if unmanaged.
func (manager *Manager) Baseline(path string) ([]byte, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return nil, errors.New("host owner is closed")
	}
	if index := manager.index(path); index >= 0 {
		return append([]byte(nil), manager.state.Records[index].Original...), nil
	}
	body, _, _, _, err := readFile(path)
	return body, err
}

func (manager *Manager) index(path string) int {
	for index, entry := range manager.state.Records {
		if entry.Path == path {
			return index
		}
	}
	return -1
}

func (manager *Manager) rollback(previous []record, cause error) error {
	var failures []error
	for _, entry := range manager.state.Records {
		target, exists := entry.Original, entry.Exists
		for _, old := range previous {
			if old.Path == entry.Path {
				target, exists = old.Applied, true
				break
			}
		}
		if err := manager.restoreRecord(entry, target, exists); err != nil {
			failures = append(failures, err)
		}
	}
	if len(failures) == 0 {
		manager.state.Records = previous
		failures = append(failures, manager.save())
	}
	return errors.Join(append([]error{cause}, failures...)...)
}

func (manager *Manager) restoreRecord(entry record, target []byte, exists bool) error {
	current, mode, uid, gid, err := readFile(entry.Path)
	if errors.Is(err, os.ErrNotExist) && !exists {
		return nil
	}
	if err != nil {
		return err
	}
	baselineAllowed := entry.Exists && (manager.recovery || entry.PendingExists || (exists && bytes.Equal(target, current))) && bytes.Equal(current, entry.Original)
	if mode != entry.Mode || uid != entry.UID || gid != entry.GID ||
		!bytes.Equal(current, entry.Applied) && (!entry.PendingExists || !bytes.Equal(current, entry.Pending)) && !baselineAllowed {
		return fmt.Errorf("%w: %s", ErrConflict, entry.Path)
	}
	if exists {
		if bytes.Equal(current, target) {
			return nil
		}
		return manager.publish(entry.Path, target, entry.Mode, entry.UID, entry.GID)
	}
	if err := os.Remove(entry.Path); err != nil {
		return fmt.Errorf("remove managed host file: %w", err)
	}
	return syncDir(filepath.Dir(entry.Path))
}

func (manager *Manager) restoreLocked() error {
	for len(manager.state.Records) > 0 {
		index := len(manager.state.Records) - 1
		entry := manager.state.Records[index]
		if err := manager.restoreRecord(entry, entry.Original, entry.Exists); err != nil {
			return err
		}
		manager.state.Records = manager.state.Records[:index]
		if err := manager.save(); err != nil {
			return err
		}
	}
	return nil
}

// Close restores original host files, persists the cleared journal, and releases the ownership lock.
func (manager *Manager) Close() error {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return nil
	}
	err := manager.restoreLocked()
	manager.closed = true
	return errors.Join(err, manager.lock.Close())
}

func (manager *Manager) save() error {
	if err := manager.validateJournal(); err != nil {
		return err
	}
	body, err := json.Marshal(manager.state)
	if err != nil {
		return fmt.Errorf("encode host ownership journal: %w", err)
	}
	return atomicWrite(filepath.Join(manager.dir, "journal.json"), body, 0o600, os.Geteuid(), os.Getegid())
}

func readFile(path string) ([]byte, os.FileMode, int, int, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, 0, 0, fmt.Errorf("open managed host file %q: %w", path, err)
	}
	file := os.NewFile(uintptr(fd), path)
	readBody := func() ([]byte, os.FileMode, int, int, error) {
		info, statErr := file.Stat()
		if statErr != nil || !info.Mode().IsRegular() || info.Size() > 32*maxFileBytes {
			return nil, 0, 0, 0, errors.New("host configuration must be a bounded regular file")
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, 0, 0, 0, errors.New("host file ownership unavailable")
		}
		body, readErr := io.ReadAll(io.LimitReader(file, 32*maxFileBytes+1))
		if len(body) > 32*maxFileBytes {
			readErr = errors.New("host file exceeds size limit")
		}
		return body, info.Mode().Perm(), int(stat.Uid), int(stat.Gid), readErr
	}
	body, mode, uid, gid, readErr := readBody()
	return body, mode, uid, gid, errors.Join(readErr, file.Close())
}

func atomicWrite(path string, body []byte, mode os.FileMode, uid, gid int) (retErr error) {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".adbind-*")
	if err != nil {
		return fmt.Errorf("create temporary host file: %w", err)
	}
	temporaryPath := file.Name()
	renamed := false
	defer func() {
		if !renamed {
			retErr = errors.Join(retErr, os.Remove(temporaryPath))
		}
	}()
	if err = file.Chmod(mode); err == nil {
		err = file.Chown(uid, gid)
	}
	if err == nil {
		_, err = file.Write(body)
	}
	if err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return fmt.Errorf("prepare replacement host file: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("publish replacement host file: %w", err)
	}
	renamed = true
	return syncDir(dir)
}

func syncDir(path string) error {
	// Match the directory resolution used by rename, but never open a non-directory.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_DIRECTORY, 0)
	if err != nil {
		return fmt.Errorf("open host file directory for sync: %w", err)
	}
	dir := os.NewFile(uintptr(fd), path)
	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		return fmt.Errorf("sync and close host file directory: %w", err)
	}
	return nil
}
