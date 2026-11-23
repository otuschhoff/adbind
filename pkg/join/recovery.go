package join

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

// ErrRecoveryRequired marks a mutation that must be recovered from its durable journal before retrying.
var ErrRecoveryRequired = errors.New("host join or SPN recovery required")

// RecoveryFailure identifies the durable join or SPN recovery journal that requires operator action.
type RecoveryFailure struct {
	Stage     string
	Directory string
	cause     error
}

func (e *RecoveryFailure) Error() string {
	return fmt.Sprintf("recovery_required at %s: inspect %s/journal.json; retain private candidate.keytab and original artifacts; AD changes are not rolled back; do not blindly rerun join or reset credentials", e.Stage, e.Directory)
}

func (e *RecoveryFailure) Unwrap() []error {
	return []error{ErrRecoveryRequired, e.cause}
}

type recoveryRecord struct {
	Version       int                `json:"version"`
	Operation     string             `json:"operation"`
	Principal     string             `json:"principal"`
	Stage         string             `json:"stage"`
	Keytab        string             `json:"keytab"`
	Krb5Conf      string             `json:"krb5_conf,omitempty"`
	Identity      string             `json:"identity"`
	ObjectDN      string             `json:"object_dn,omitempty"`
	ObjectSID     string             `json:"object_sid,omitempty"`
	ObjectGUID    string             `json:"object_guid,omitempty"`
	KVNO          uint32             `json:"kvno"`
	KVNOConfirmed bool               `json:"kvno_confirmed"`
	SPN           string             `json:"spn,omitempty"`
	LDAPServer    string             `json:"ldap_server,omitempty"`
	CreateMarker  string             `json:"create_marker,omitempty"`
	History       []string           `json:"history"`
	Originals     []recoveryOriginal `json:"originals"`
}

type recoveryOriginal struct {
	Path   string      `json:"path"`
	Backup string      `json:"backup,omitempty"`
	Exists bool        `json:"exists"`
	SHA256 string      `json:"sha256,omitempty"`
	Mode   os.FileMode `json:"mode"`
	UID    int         `json:"uid"`
	GID    int         `json:"gid"`
}

type joinTransaction struct {
	dir      string
	marker   string
	record   recoveryRecord
	locks    []*os.File
	mutated  bool
	complete bool
	hook     func(string) error
}

func beginJoinTransaction(ctx context.Context, operation, principal, keytabPath, confPath string) (_ *joinTransaction, err error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("start join recovery transaction: %w", ctxErr)
	}
	keytabPath, err = filepath.Abs(keytabPath)
	if err != nil {
		return nil, fmt.Errorf("resolve recovery keytab path: %w", err)
	}
	if confPath != "" {
		confPath, err = filepath.Abs(confPath)
		if err != nil {
			return nil, fmt.Errorf("resolve recovery configuration path: %w", err)
		}
	}
	for _, path := range []string{keytabPath, confPath} {
		if path != "" && (strings.HasSuffix(path, ".identity.json") ||
			strings.HasSuffix(path, ".join-pending.json") || strings.HasSuffix(path, ".adbind-join.lock") ||
			strings.HasPrefix(filepath.Base(path), ".adjoin-")) {
			return nil, errors.New("artifact destination uses the reserved join recovery namespace")
		}
	}
	identity := keytabutil.JoinIdentityPath(keytabPath)
	paths := []string{keytabPath, identity}
	if confPath != "" {
		paths = append(paths, confPath)
	}
	sort.Strings(paths)
	tx := &joinTransaction{
		marker: keytabutil.JoinPendingPath(keytabPath),
		record: recoveryRecord{
			Version: 1, Operation: operation, Principal: principal, Stage: "prepared",
			Keytab: keytabPath, Krb5Conf: confPath, Identity: identity,
		},
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, tx.finish())
		}
	}()
	for index, path := range paths {
		if index > 0 && paths[index-1] == path {
			return nil, errors.New("join artifact destinations must be distinct")
		}
		if parentErr := netutil.ValidateOwnedParents(path); parentErr != nil {
			return nil, fmt.Errorf("check recovery artifact parents: %w", parentErr)
		}
		parent, parentErr := os.Lstat(filepath.Dir(path))
		if parentErr != nil || !parent.IsDir() || parent.Mode().Perm()&0o022 != 0 {
			return nil, errors.Join(errors.New("join artifact's direct parent must not be group/world writable, including sticky directories"), parentErr)
		}
		lock, lockErr := lockJoinArtifact(path + ".adbind-join.lock")
		if lockErr != nil {
			return nil, lockErr
		}
		tx.locks = append(tx.locks, lock)
		probe, createTempErr := os.CreateTemp(filepath.Dir(path), ".adjoin-preflight-*")
		if createTempErr != nil {
			return nil, fmt.Errorf("create join preflight probe: %w", createTempErr)
		}
		createTempErr = preserveArtifactOwner(probe, path)
		createTempErr = errors.Join(createTempErr, probe.Close(), os.Remove(probe.Name()))
		if createTempErr != nil {
			return nil, createTempErr
		}
		if syncErr := syncJoinDirectory(filepath.Dir(path)); syncErr != nil {
			return nil, syncErr
		}
	}
	if pendingErr := keytabutil.CheckJoinPending(keytabPath); pendingErr != nil {
		return nil, fmt.Errorf("check for pending join publication: %w", pendingErr)
	}
	var token [16]byte
	if _, readErr := rand.Read(token[:]); readErr != nil {
		return nil, fmt.Errorf("generate recovery directory token: %w", readErr)
	}
	dir := filepath.Join(filepath.Dir(keytabPath), ".adjoin-recovery-"+hex.EncodeToString(token[:]))
	if mkdirErr := os.Mkdir(dir, 0o700); mkdirErr != nil {
		return nil, fmt.Errorf("create join recovery directory: %w", mkdirErr)
	}
	tx.dir = dir
	if syncJoinDirectoryErr := syncJoinDirectory(filepath.Dir(dir)); syncJoinDirectoryErr != nil {
		return nil, syncJoinDirectoryErr
	}
	// Backups are private even when the active krb5.conf/identity is public.
	for index, path := range paths {
		original := recoveryOriginal{Path: path}
		info, statErr := os.Lstat(path)
		if errors.Is(statErr, os.ErrNotExist) {
			tx.record.Originals = append(tx.record.Originals, original)
			continue
		}
		if statErr != nil {
			return nil, fmt.Errorf("inspect original join artifact: %w", statErr)
		}
		if !info.Mode().IsRegular() || info.Size() > 4<<20 {
			return nil, errors.New("join artifact must be a bounded regular file")
		}
		original.Exists, original.Mode = true, info.Mode().Perm()
		original.UID, original.GID, err = artifactOwner(info)
		if err != nil {
			return nil, err
		}
		read := netutil.ReadTrustedFile
		if path == keytabPath {
			read = netutil.ReadPrivateFile
			if os.Geteuid() == 0 {
				read = netutil.ReadRootPrivateFile
			}
		}
		body, err := read(path, 4<<20)
		if err != nil {
			return nil, err
		}
		original.Backup = fmt.Sprintf("original-%d", index)
		original.SHA256 = fmt.Sprintf("%x", sha256.Sum256(body))
		err = tx.stage(original.Backup, body)
		clear(body)
		if err != nil {
			return nil, err
		}
		tx.record.Originals = append(tx.record.Originals, original)
	}
	if err := tx.save("prepared"); err != nil {
		return nil, err
	}
	return tx, nil
}

func (tx *joinTransaction) stage(name string, body []byte) error {
	if name != filepath.Base(name) || name == "." || len(body) > 4<<20 {
		return errors.New("invalid bounded join recovery artifact")
	}
	if tx.hook != nil {
		if err := tx.hook("stage_" + name); err != nil {
			return err
		}
	}
	return writeFileAtomically(filepath.Join(tx.dir, name), body, 0o600)
}

func (tx *joinTransaction) save(stage string) error {
	if tx.hook != nil {
		if err := tx.hook(stage); err != nil {
			return err
		}
	}
	record := tx.record
	record.Stage = stage
	record.History = append(append([]string(nil), record.History...), stage)
	if len(record.History) > 128 {
		return errors.New("join recovery stage history exceeded its bound")
	}
	body, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return fmt.Errorf("encode join recovery journal: %w", err)
	}
	if err := tx.stage("journal.json", body); err != nil {
		return err
	}
	tx.record = record
	return nil
}

func (tx *joinTransaction) intent(ctx context.Context, stage string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("prepare join recovery intent: %w", err)
	}
	if !tx.mutated {
		for _, original := range tx.record.Originals {
			if originalErr := tx.checkOriginal(original); originalErr != nil {
				return originalErr
			}
		}
	}
	if err := tx.save(stage); err != nil {
		return err
	}
	if !tx.mutated {
		body, err := json.Marshal(keytabutil.JoinPending{Version: 1, RecoveryDirectory: tx.dir})
		if err != nil {
			return fmt.Errorf("encode join pending marker: %w", err)
		}
		if err := writeFileAtomically(tx.marker, body, 0o644); err != nil {
			// A rename may have succeeded even when directory sync failed.
			tx.mutated = true
			return err
		}
		tx.mutated = true
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("finish recording join recovery intent: %w", err)
	}
	return nil
}

func (tx *joinTransaction) publish(ctx context.Context, path, candidate, stage string, mode os.FileMode) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve join publication path: %w", err)
	}
	for _, original := range tx.record.Originals {
		if original.Path == absolute {
			if originalErr := tx.checkOriginal(original); originalErr != nil {
				return originalErr
			}
		}
	}
	if intentErr := tx.intent(ctx, "publishing_"+stage); intentErr != nil {
		return intentErr
	}
	body, err := netutil.ReadPrivateFile(filepath.Join(tx.dir, candidate), 4<<20)
	if err != nil {
		return fmt.Errorf("read staged join artifact for publication: %w", err)
	}
	defer clear(body)
	if tx.hook != nil {
		if err := tx.hook("write_" + stage); err != nil {
			return err
		}
	}
	if err := writeFileAtomically(path, body, mode); err != nil {
		return err
	}
	return tx.save(stage + "_published")
}

func (tx *joinTransaction) checkOriginal(original recoveryOriginal) error {
	info, err := os.Lstat(original.Path)
	if !original.Exists && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !original.Exists || !info.Mode().IsRegular() || info.Mode().Perm() != original.Mode {
		return errors.New("active artifact changed outside join ownership; refuse overwrite")
	}
	uid, gid, err := artifactOwner(info)
	if err != nil || uid != original.UID || gid != original.GID {
		return errors.New("active artifact owner changed outside join ownership")
	}
	body, err := readJoinOriginal(original.Path, tx.record.Keytab)
	defer clear(body)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(body)) != original.SHA256 {
		return errors.New("active artifact contents changed outside join ownership")
	}
	return nil
}

func readJoinOriginal(path, keytabPath string) ([]byte, error) {
	read := netutil.ReadTrustedFile
	if path == keytabPath {
		read = netutil.ReadPrivateFile
		if os.Geteuid() == 0 {
			read = netutil.ReadRootPrivateFile
		}
	}
	return read(path, 4<<20)
}

func (tx *joinTransaction) commit(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("commit join recovery transaction: %w", err)
	}
	if err := tx.save("published"); err != nil {
		return err
	}
	if tx.hook != nil {
		if err := tx.hook("remove_pending"); err != nil {
			return err
		}
	}
	if err := os.Remove(tx.marker); err != nil {
		return fmt.Errorf("remove published join's pending marker: %w", err)
	}
	if err := syncJoinDirectory(filepath.Dir(tx.marker)); err != nil {
		return err
	}
	tx.complete = true
	return nil
}

func (tx *joinTransaction) failure(err error) error {
	if err != nil && tx.mutated && !tx.complete {
		return &RecoveryFailure{Stage: tx.record.Stage, Directory: tx.dir, cause: err}
	}
	return err
}

func (tx *joinTransaction) finish() error {
	var result error
	if tx.dir != "" && (!tx.mutated || tx.complete) {
		entries, err := os.ReadDir(tx.dir)
		result = errors.Join(result, err)
		for _, entry := range entries {
			result = errors.Join(result, os.Remove(filepath.Join(tx.dir, entry.Name())))
		}
		result = errors.Join(result, os.Remove(tx.dir), syncJoinDirectory(filepath.Dir(tx.dir)))
	}
	for _, lock := range tx.locks {
		result = errors.Join(result, lock.Close())
	}
	return result
}
