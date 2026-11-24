package windowsjoin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

type diskStore struct {
	dir       *windowsplatform.ManagedDirectory
	lock      *os.File
	root      string
	keytab    string
	ownership string
	sequence  uint32
	readOnly  bool
}

func openDiskStore(o Options, create bool) (*diskStore, error) {
	return openDiskStoreMode(o, create, false)
}

func openDiskStoreMode(o Options, create, readOnly bool) (_ *diskStore, err error) {
	if readOnly && create {
		return nil, errors.New("inspection cannot create a publication directory")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil, errors.New("dedicated keytab publication requires elevation, not merely AD authority")
	}
	if ownershipPathErr := windowsplatform.ValidateLocalPath(o.OwnershipRecord); ownershipPathErr != nil {
		return nil, fmt.Errorf("check Windows ownership record path: %w", ownershipPathErr)
	}
	root, err := publicationRoot(o, readOnly)
	if err != nil {
		return nil, err
	}
	dir, _, err := windowsplatform.OpenAdminDirectory(root, create)
	if err != nil {
		return nil, fmt.Errorf("open private Windows publication directory: %w", err)
	}
	s := &diskStore{dir: dir, root: root, keytab: filepath.Base(o.Keytab), ownership: filepath.Base(o.OwnershipRecord), readOnly: readOnly}
	defer func() {
		if err != nil {
			err = errors.Join(err, s.Close())
		}
	}()
	lock, err := dir.OpenFile("w20-lock", !readOnly, false)
	if !readOnly && errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION) {
		lock, err = dir.OpenFile("w20-lock", false, false)
	}
	if err != nil {
		return nil, fmt.Errorf("open Windows publication lock: %w", err)
	}
	s.lock = lock
	var overlapped windows.Overlapped
	if err := windows.LockFileEx(windows.Handle(lock.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlapped); err != nil {
		return nil, errors.Join(errors.New("another provisioning operation owns this directory"), err)
	}
	return s, nil
}

func publicationRoot(o Options, readOnly bool) (string, error) {
	root := filepath.Dir(o.OwnershipRecord)
	if o.Resume == "" && !readOnly {
		if keytabPathErr := windowsplatform.ValidateLocalPath(o.Keytab); keytabPathErr != nil {
			return "", fmt.Errorf("check Windows keytab path: %w", keytabPathErr)
		}
		if !strings.EqualFold(filepath.Dir(o.Keytab), root) {
			return "", errors.New("keytab and ownership record must share one private publication directory")
		}
	}
	for _, path := range []string{o.Keytab, o.OwnershipRecord} {
		if path != "" && strings.HasPrefix(strings.ToLower(filepath.Base(path)), "w20-") {
			return "", errors.New("output names cannot use the reserved w20- operation namespace")
		}
	}
	return root, nil
}

func (s *diskStore) Close() error {
	var err error
	if s.lock != nil {
		err = s.lock.Close()
	}
	return errors.Join(err, s.dir.Close())
}

func (s *diskStore) read(name string, maximum int64) (_ []byte, err error) {
	file, err := s.dir.OpenFile(name, false, false)
	if errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, fmt.Errorf("open private Windows artifact for reading: %w", err)
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	data, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(data)) > maximum {
		clear(data)
		return nil, errors.Join(errors.New("private operation artifact exceeds its bound"), err)
	}
	return data, nil
}

func (s *diskStore) write(name string, data []byte) (err error) {
	if s.readOnly {
		return errors.New("read-only inspection cannot write operation artifacts")
	}
	file, err := s.dir.OpenFile(name, true, false)
	if err != nil {
		return fmt.Errorf("create private Windows artifact: %w", err)
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	if n, writeErr := file.Write(data); writeErr != nil || n != len(data) {
		return errors.Join(writeErr, io.ErrShortWrite)
	}
	if syncErr := file.Sync(); syncErr != nil {
		return fmt.Errorf("sync private Windows artifact: %w", syncErr)
	}
	if _, seekErr := file.Seek(0, io.SeekStart); seekErr != nil {
		return fmt.Errorf("rewind private Windows artifact for readback: %w", seekErr)
	}
	actual, err := io.ReadAll(io.LimitReader(file, int64(len(data)+1)))
	defer clear(actual)
	if err != nil || !bytes.Equal(actual, data) {
		return errors.Join(errors.New("private artifact readback differs"), err)
	}
	return nil
}

func decodeRecord(data []byte) (Record, error) {
	var record Record
	reader := bytes.NewReader(data)
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return Record{}, errors.New("protected ownership/operation metadata is invalid")
	}
	if err := decoder.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return Record{}, errors.New("protected metadata must contain exactly one JSON record")
	}
	return record, nil
}

func (s *diskStore) Begin(ctx context.Context, r Record) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("begin protected join operation: %w", err)
	}
	if r.NewObject {
		for _, name := range []string{s.keytab, s.ownership} {
			data, err := s.read(name, 65536)
			clear(data)
			if !errors.Is(err, os.ErrNotExist) {
				return errors.Join(errors.New("new creation requires absent local destinations"), err)
			}
		}
	}
	s.sequence = 0
	return s.Save(ctx, r)
}

func (s *diskStore) Save(ctx context.Context, r Record) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("save protected join operation: %w", err)
	}
	if s.sequence == ^uint32(0) {
		return errors.New("operation journal sequence exhausted")
	}
	encoded, err := json.Marshal(r)
	if err != nil || len(encoded) > 16384 {
		return errors.Join(errors.New("operation metadata cannot be encoded within its bound"), err)
	}
	s.sequence++
	return s.write(fmt.Sprintf("w20-%s-%010d.json", r.OperationID, s.sequence), encoded)
}

func (s *diskStore) Ownership(ctx context.Context) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, fmt.Errorf("read protected join ownership record: %w", err)
	}
	data, err := s.read(s.ownership, 16384)
	if err != nil {
		return Record{}, err
	}
	return decodeRecord(data)
}

func (s *diskStore) Load(ctx context.Context, id string) (Record, []byte, error) {
	record, err := s.loadRecord(ctx, id)
	if err != nil {
		return Record{}, nil, err
	}
	if validateRecordErr := validateRecord(record); validateRecordErr != nil {
		return Record{}, nil, validateRecordErr
	}
	candidate, err := s.read("w20-"+id+".candidate", 65536)
	return record, candidate, err
}

func (s *diskStore) loadRecord(ctx context.Context, id string) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, fmt.Errorf("load protected join operation record: %w", err)
	}
	if !operationID.MatchString(id) {
		return Record{}, errors.New("invalid operation ID")
	}
	directory, err := os.Open(s.root)
	if err != nil {
		return Record{}, fmt.Errorf("open Windows journal directory: %w", err)
	}
	entries, readErr := directory.ReadDir(4097)
	if errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	err = errors.Join(readErr, directory.Close())
	if err != nil {
		return Record{}, err
	}
	if len(entries) > 4096 {
		return Record{}, errors.New("publication directory exceeds its operation bound")
	}
	prefix := "w20-" + id + "-"
	latest := latestJournalName(entries, prefix)
	if latest == "" {
		return Record{}, os.ErrNotExist
	}
	number, err := strconvSequence(strings.TrimSuffix(strings.TrimPrefix(latest, prefix), ".json"))
	if err != nil {
		return Record{}, err
	}
	s.sequence = number
	data, err := s.read(latest, 16384)
	if err != nil {
		return Record{}, err
	}
	record, err := decodeRecord(data)
	if err != nil {
		return Record{}, err
	}
	if validateJournalRecord(record) != nil || record.OperationID != id ||
		!strings.EqualFold(record.Plan.OwnershipRecord, filepath.Join(s.root, s.ownership)) ||
		!strings.EqualFold(filepath.Dir(record.Plan.Keytab), s.root) {
		return Record{}, errors.New("operation record does not belong to the private publication directory")
	}
	s.keytab = filepath.Base(record.Plan.Keytab)
	return record, nil
}

func latestJournalName(entries []os.DirEntry, prefix string) string {
	var latest string
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".json") {
			latest = max(latest, name)
		}
	}
	return latest
}

func strconvSequence(value string) (uint32, error) {
	if len(value) != 10 {
		return 0, errors.New("invalid journal sequence")
	}
	var n uint64
	for _, char := range value {
		if char < '0' || char > '9' {
			return 0, errors.New("invalid journal sequence")
		}
		n = n*10 + uint64(char-'0')
	}
	if n == 0 || n > uint64(^uint32(0)) {
		return 0, errors.New("invalid journal sequence")
	}
	return uint32(n), nil
}

func (s *diskStore) StageCandidate(ctx context.Context, r Record, candidate []byte) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("stage candidate keytab: %w", err)
	}
	return s.write("w20-"+r.OperationID+".candidate", candidate)
}

func (s *diskStore) immutable(name string, data []byte) error {
	current, err := s.read(name, 65536)
	defer clear(current)
	if errors.Is(err, os.ErrNotExist) {
		return s.write(name, data)
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(current, data) {
		return errors.New("retained publication staging differs from the proven candidate")
	}
	return nil
}

func (s *diskStore) replace(source, destination string) error {
	if s.readOnly {
		return errors.New("read-only inspection cannot replace operation artifacts")
	}
	from, err := windows.UTF16PtrFromString(filepath.Join(s.root, source))
	if err != nil {
		return fmt.Errorf("encode staged Windows artifact path: %w", err)
	}
	to, err := windows.UTF16PtrFromString(filepath.Join(s.root, destination))
	if err != nil {
		return fmt.Errorf("encode published Windows artifact path: %w", err)
	}
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return fmt.Errorf("replace published Windows artifact: %w", err)
	}
	return nil
}

func (s *diskStore) Publish(ctx context.Context, r Record, candidate []byte, previous *Record) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start join artifact publication: %w", err)
	}
	if validateRecord(r) != nil || r.Stage != Publishing || validateCandidate(r.Plan, r.Object, candidate) != nil {
		return errors.New("unproven candidate publication refused")
	}
	candidateHash := sha256.Sum256(candidate)
	if hex.EncodeToString(candidateHash[:]) != r.KeytabSHA256 {
		return errors.New("candidate bytes do not match the proven publication generation")
	}
	actual, err := s.read(s.keytab, 65536)
	defer clear(actual)
	if err == nil {
		if backupErr := s.protectPreviousKeytab(r, previous, actual); backupErr != nil {
			return backupErr
		}
	} else if !errors.Is(err, os.ErrNotExist) || previous != nil {
		return errors.Join(errors.New("destination generation cannot be proven"), err)
	}
	next := "w20-" + r.OperationID + ".publication"
	if writeCandidateErr := s.immutable(next, candidate); writeCandidateErr != nil {
		return writeCandidateErr
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return fmt.Errorf("publish replacement keytab: %w", contextErr)
	}
	if replaceKeytabErr := s.replace(next, s.keytab); replaceKeytabErr != nil {
		return replaceKeytabErr
	}
	metadata := r
	metadata.Stage = Published
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return fmt.Errorf("encode published ownership metadata: %w", err)
	}
	nextMetadata := fmt.Sprintf("w20-%s-%010d.ownership", r.OperationID, s.sequence)
	if err := s.immutable(nextMetadata, encoded); err != nil {
		return err
	}
	return s.replace(nextMetadata, s.ownership)
}

func (s *diskStore) protectPreviousKeytab(r Record, previous *Record, actual []byte) error {
	digest := sha256.Sum256(actual)
	hash := hex.EncodeToString(digest[:])
	if hash == r.KeytabSHA256 {
		return nil
	}
	if previous == nil || hash != previous.KeytabSHA256 || previous.Generation+1 != r.Generation {
		return errors.New("destination keytab generation changed")
	}
	backup := "w20-" + r.OperationID + ".previous-keytab"
	saved, err := s.read(backup, 65536)
	if errors.Is(err, os.ErrNotExist) {
		err = s.write(backup, actual)
	} else if err == nil && !bytes.Equal(saved, actual) {
		err = errors.New("existing private backup differs from prior keytab")
	}
	clear(saved)
	return err
}
