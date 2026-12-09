package logging

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// RecordMaxBytes is the write limit for one private recording.
	RecordMaxBytes = 1 << 20
	// RecordMaxFiles bounds retained recordings for a directory and prefix.
	RecordMaxFiles = 32
)

// RecordRegistry coordinates retention and protects active recordings from
// pruning. Its zero value is ready to use. Share one registry across all
// recorders in the runtime and keep it across configuration reloads.
type RecordRegistry struct {
	mu     sync.Mutex
	active map[string]int
}

// PrivateRecord is a size-limited recording file. Writes exceeding the
// remaining capacity are rejected rather than truncated.
type PrivateRecord struct {
	file     *os.File
	registry *RecordRegistry
	size     int
	mu       sync.Mutex
}

// PrepareRecordDir ensures dir meets the platform's private-directory requirements.
func PrepareRecordDir(dir string) error {
	return prepareRecordDir(dir)
}

// NewPrivateRecord creates a timestamped recording in a private directory.
// It removes older inactive files with the same prefix to enforce RecordMaxFiles
// and fails if no space can be made without removing an active file.
func (r *RecordRegistry) NewPrivateRecord(dir, prefix string) (*PrivateRecord, error) {
	if r == nil {
		return nil, errors.New("private recording requires a registry")
	}
	if prefix == "" || strings.ContainsAny(prefix, `/\`) {
		return nil, errors.New("invalid record prefix")
	}
	if prepareErr := PrepareRecordDir(dir); prepareErr != nil {
		return nil, prepareErr
	}
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve private recording directory: %w", err)
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("absolutize private recording directory: %w", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if pruneErr := r.pruneRecords(dir, prefix); pruneErr != nil {
		return nil, pruneErr
	}
	file, err := os.CreateTemp(dir, prefix+"-"+time.Now().UTC().Format("20060102-150405.000000000")+"-*.log")
	if err != nil {
		return nil, fmt.Errorf("create private recording: %w", err)
	}
	if r.active == nil {
		r.active = make(map[string]int)
	}
	r.active[file.Name()]++
	return &PrivateRecord{file: file, registry: r}, nil
}

// pruneRecords must run with r.mu held.
func (r *RecordRegistry) pruneRecords(dir, prefix string) error {
	active := 0
	for path, count := range r.active {
		if filepath.Dir(path) == dir && strings.HasPrefix(filepath.Base(path), prefix+"-") {
			active += count
		}
	}
	if active >= RecordMaxFiles {
		return fmt.Errorf("recording limit reached: %d active files", RecordMaxFiles)
	}
	names, err := recordingNames(dir, prefix)
	if err != nil {
		return err
	}
	// Count every active handle, including files unlinked outside the registry.
	// Only the remaining directory entries are eligible for pruning.
	inactive := names[:0]
	for _, name := range names {
		if r.active[filepath.Join(dir, name)] == 0 {
			inactive = append(inactive, name)
		}
	}
	remove := active + len(inactive) - RecordMaxFiles + 1
	for _, name := range inactive {
		if remove <= 0 {
			break
		}
		path := filepath.Join(dir, name)
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("prune inactive private recording: %w", err)
		}
		remove--
	}
	return nil
}

func recordingNames(dir, prefix string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("list private recordings: %w", err)
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, prefix+"-") && strings.HasSuffix(name, ".log") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, nil
}

func (record *PrivateRecord) Write(data []byte) (int, error) {
	record.mu.Lock()
	defer record.mu.Unlock()
	if record.file == nil {
		return 0, os.ErrClosed
	}
	if len(data) > RecordMaxBytes-record.size {
		return 0, fmt.Errorf("recording size limit reached: %d bytes", RecordMaxBytes)
	}
	written, err := record.file.Write(data)
	record.size += written
	if err != nil {
		return written, fmt.Errorf("write private recording: %w", err)
	}
	return written, nil
}

// Close closes the file and makes it eligible for retention cleanup.
// Repeated calls do nothing.
func (record *PrivateRecord) Close() error {
	record.mu.Lock()
	defer record.mu.Unlock()
	if record.file == nil {
		return nil
	}
	r := record.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	err := record.file.Close()
	path := record.file.Name()
	r.active[path]--
	if r.active[path] == 0 {
		delete(r.active, path)
	}
	record.file = nil
	if err != nil {
		return fmt.Errorf("close private recording: %w", err)
	}
	return nil
}
