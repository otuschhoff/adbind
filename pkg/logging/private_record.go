package logging

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const RecordMaxBytes = 1 << 20
const RecordMaxFiles = 32

var recordMu sync.Mutex
var activeRecords = make(map[string]bool)

type PrivateRecord struct {
	file *os.File
	size int
	mu   sync.Mutex
}

func PrepareRecordDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 || !ok || int(owner.Uid) != os.Geteuid() {
		return fmt.Errorf("record directory must be private, owned by the current user, and not a symlink: %s", dir)
	}
	return nil
}

func NewPrivateRecord(dir, prefix string) (*PrivateRecord, error) {
	if prefix == "" || strings.ContainsAny(prefix, `/\`) {
		return nil, fmt.Errorf("invalid record prefix")
	}
	if err := PrepareRecordDir(dir); err != nil {
		return nil, err
	}
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, err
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
		return nil, err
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
			if err := os.Remove(path); err != nil {
				return nil, err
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
		return nil, err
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
	return written, err
}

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
	return err
}
