package logging

import (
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

var (
	recordMu      sync.Mutex
	activeRecords = make(map[string]bool)
)

// PrivateRecord is a size-limited recording file. Writes exceeding the
// remaining capacity are rejected rather than truncated.
type PrivateRecord struct {
	file *os.File
	size int
	mu   sync.Mutex
}

// PrepareRecordDir ensures dir meets the platform's private-directory requirements.
func PrepareRecordDir(dir string) error {
	return prepareRecordDir(dir)
}

// NewPrivateRecord creates a timestamped recording in a private directory.
// It removes older inactive files with the same prefix to enforce RecordMaxFiles
// and fails if no space can be made without removing an active file.
func NewPrivateRecord(dir, prefix string) (*PrivateRecord, error) {
	if prefix == "" || strings.ContainsAny(prefix, `/\`) {
		return nil, fmt.Errorf("invalid record prefix")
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
	recordMu.Lock()
	defer recordMu.Unlock()
	active := 0
	for path := range activeRecords {
		if filepath.Dir(path) == dir && strings.HasPrefix(filepath.Base(path), prefix+"-") {
			active++
		}
	}
	if active >= RecordMaxFiles {
		return nil, fmt.Errorf("recording limit reached: %d active files", RecordMaxFiles)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("list private recordings: %w", err)
	}
	var names []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix+"-") && strings.HasSuffix(entry.Name(), ".log") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	for len(names) >= RecordMaxFiles {
		removed := false
		for index, name := range names {
			path := filepath.Join(dir, name)
			if activeRecords[path] {
				continue
			}
			if removeErr := os.Remove(path); removeErr != nil {
				return nil, fmt.Errorf("prune inactive private recording: %w", removeErr)
			}
			names = append(names[:index], names[index+1:]...)
			removed = true
			break
		}
		if !removed {
			return nil, fmt.Errorf("recording limit reached: %d active files", RecordMaxFiles)
		}
	}
	file, err := os.CreateTemp(dir, prefix+"-"+time.Now().UTC().Format("20060102-150405.000000000")+"-*.log")
	if err != nil {
		return nil, fmt.Errorf("create private recording: %w", err)
	}
	activeRecords[file.Name()] = true
	return &PrivateRecord{file: file}, nil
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
	recordMu.Lock()
	defer recordMu.Unlock()
	err := record.file.Close()
	delete(activeRecords, record.file.Name())
	record.file = nil
	if err != nil {
		return fmt.Errorf("close private recording: %w", err)
	}
	return nil
}
