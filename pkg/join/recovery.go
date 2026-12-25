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
	"slices"
	"strings"

	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

const (
	recoveryRecordVersion      = 1
	recoveryTokenBytes         = 16
	modeGroupWorldWritableMask = 0o022
	joinIdentitySuffix         = ".identity.json"
	joinPendingSuffix          = ".join-pending.json"
	joinLockSuffix             = ".adbind-join.lock"
	joinTempPrefix             = ".adjoin-"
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
	if e == nil {
		return ""
	}
	return fmt.Sprintf("recovery_required at %s: inspect %s/journal.json; retain private candidate.keytab and original artifacts; AD changes are not rolled back; do not blindly rerun join or reset credentials", e.Stage, e.Directory)
}

func (e *RecoveryFailure) Unwrap() []error {
	if e == nil {
		return nil
	}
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
	if ctx == nil {
		return nil, errors.New("join recovery transaction requires a context")
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("start join recovery transaction: %w", ctxErr)
	}
	keytabPath, confPath, paths, err := joinArtifactPaths(keytabPath, confPath)
	if err != nil {
		return nil, err
	}
	tx := &joinTransaction{
		marker: keytabutil.JoinPendingPath(keytabPath),
		record: recoveryRecord{
			Version: recoveryRecordVersion, Operation: operation, Principal: principal, Stage: "prepared",
			Keytab: keytabPath, Krb5Conf: confPath, Identity: keytabutil.JoinIdentityPath(keytabPath),
		},
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, tx.finish())
		}
	}()
	if err := tx.preflightArtifacts(paths); err != nil {
		return nil, err
	}
	if err := tx.createRecoveryDirectory(keytabPath); err != nil {
		return nil, err
	}
	for index, path := range paths {
		if err := tx.backupArtifact(index, path, path == keytabPath); err != nil {
			return nil, err
		}
	}
	if err := tx.save("prepared"); err != nil {
		return nil, err
	}
	return tx, nil
}

func joinArtifactPaths(keytabPath, confPath string) (string, string, []string, error) {
	var err error
	keytabPath, err = filepath.Abs(keytabPath)
	if err != nil {
		return "", "", nil, fmt.Errorf("resolve recovery keytab path: %w", err)
	}
	if confPath != "" {
		confPath, err = filepath.Abs(confPath)
		if err != nil {
			return "", "", nil, fmt.Errorf("resolve recovery configuration path: %w", err)
		}
	}
	for _, path := range []string{keytabPath, confPath} {
		if path != "" && (strings.HasSuffix(path, joinIdentitySuffix) ||
			strings.HasSuffix(path, joinPendingSuffix) || strings.HasSuffix(path, joinLockSuffix) ||
			strings.HasPrefix(filepath.Base(path), joinTempPrefix)) {
			return "", "", nil, errors.New("artifact destination uses the reserved join recovery namespace")
		}
	}
	identity := keytabutil.JoinIdentityPath(keytabPath)
	paths := []string{keytabPath, identity}
	if confPath != "" {
		paths = append(paths, confPath)
	}
	slices.Sort(paths)
	return keytabPath, confPath, paths, nil
}

func (tx *joinTransaction) preflightArtifacts(paths []string) error {
	for index, path := range paths {
		if index > 0 && paths[index-1] == path {
			return errors.New("join artifact destinations must be distinct")
		}
		if err := tx.preflightArtifact(path); err != nil {
			return err
		}
	}
	return nil
}

func (tx *joinTransaction) preflightArtifact(path string) error {
	if err := netutil.ValidateOwnedParents(path); err != nil {
		return fmt.Errorf("check recovery artifact parents: %w", err)
	}
	dir := filepath.Dir(path)
	parent, err := os.Lstat(dir)
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&modeGroupWorldWritableMask != 0 {
		return errors.Join(errors.New("join artifact's direct parent must not be group/world writable, including sticky directories"), err)
	}
	lock, err := lockJoinArtifact(path + joinLockSuffix)
	if err != nil {
		return err
	}
	tx.locks = append(tx.locks, lock)
	probe, err := os.CreateTemp(dir, joinTempPrefix+"preflight-*")
	if err != nil {
		return fmt.Errorf("create join preflight probe: %w", err)
	}
	if err := errors.Join(preserveArtifactOwner(probe, path), probe.Close(), os.Remove(probe.Name())); err != nil {
		return err
	}
	return syncJoinDirectory(dir)
}

func (tx *joinTransaction) createRecoveryDirectory(keytabPath string) error {
	if pendingErr := keytabutil.CheckJoinPending(keytabPath); pendingErr != nil {
		return fmt.Errorf("check for pending join publication: %w", pendingErr)
	}
	var token [recoveryTokenBytes]byte
	if _, readErr := rand.Read(token[:]); readErr != nil {
		return fmt.Errorf("generate recovery directory token: %w", readErr)
	}
	dir := filepath.Join(filepath.Dir(keytabPath), joinTempPrefix+"recovery-"+hex.EncodeToString(token[:]))
	if mkdirErr := os.Mkdir(dir, modePrivateDir); mkdirErr != nil {
		return fmt.Errorf("create join recovery directory: %w", mkdirErr)
	}
	tx.dir = dir
	return syncJoinDirectory(filepath.Dir(dir))
}

func (tx *joinTransaction) backupArtifact(index int, path string, isKeytab bool) error {
	// Backups are private even when the active krb5.conf/identity is public.
	original := recoveryOriginal{Path: path}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		tx.record.Originals = append(tx.record.Originals, original)
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect original join artifact: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxJoinArtifactBytes {
		return errors.New("join artifact must be a bounded regular file")
	}
	original.Exists, original.Mode = true, info.Mode().Perm()
	original.UID, original.GID, err = artifactOwner(info)
	if err != nil {
		return err
	}
	read := netutil.ReadTrustedFile
	if isKeytab {
		read = netutil.ReadPrivateFile
		if os.Geteuid() == 0 {
			read = netutil.ReadRootPrivateFile
		}
	}
	body, err := read(path, maxJoinArtifactBytes)
	if err != nil {
		return err
	}
	original.Backup = fmt.Sprintf("original-%d", index)
	sum := sha256.Sum256(body)
	original.SHA256 = hex.EncodeToString(sum[:])
	err = tx.stage(original.Backup, body)
	clear(body)
	if err != nil {
		return err
	}
	tx.record.Originals = append(tx.record.Originals, original)
	return nil
}

func (tx *joinTransaction) stage(name string, body []byte) error {
	if name != filepath.Base(name) || name == "." || len(body) > maxJoinArtifactBytes {
		return errors.New("invalid bounded join recovery artifact")
	}
	if tx.hook != nil {
		if err := tx.hook("stage_" + name); err != nil {
			return err
		}
	}
	return writeFileAtomically(filepath.Join(tx.dir, name), body, modePrivateFile)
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
	if len(record.History) > maxJoinHistoryEntries {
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
		if err := writeFileAtomically(tx.marker, body, modePublicFile); err != nil {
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
	body, err := netutil.ReadPrivateFile(filepath.Join(tx.dir, candidate), maxJoinArtifactBytes)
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
	return read(path, maxJoinArtifactBytes)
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
