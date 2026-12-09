//go:build linux

package automount

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

type publisherPaths struct {
	root, state, units, mountinfo, fstab string
	uid                                  uint32
	fault                                func(string) error
	existing                             bool
}

// Publisher holds the exclusive lease and durable ownership state for
// staging, publishing, and recovering systemd unit files and boot links.
type Publisher struct {
	mu                              sync.Mutex
	paths                           publisherPaths
	deps                            PublisherDependencies
	root, state, units, wants, lock *os.File
	current                         Manifest
	pending                         *publicationJournal
	closed                          bool
	fault                           func(string) error
	credentials                     CredentialsVerifier
}

type diskEntry struct {
	exists bool
	data   []byte
	link   string
	stat   unix.Stat_t
}

type manifestDocument struct {
	Manifest Manifest
	Checksum [32]byte
}

type journalDocument struct {
	Journal  publicationJournal
	Checksum [32]byte
}

func digest(value any) ([32]byte, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return [32]byte{}, &operationError{"encode publication checksum input", err}
	}
	return sha256.Sum256(body), nil
}

func (p *Publisher) boundary(ctx context.Context, name string, run func() error) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("before publication %s: %w", name, err)
	}
	if p.fault != nil {
		if err := p.fault("before:" + name); err != nil {
			return err
		}
	}
	if err := run(); err != nil {
		return err
	}
	if p.fault != nil {
		if err := p.fault("after:" + name); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("after publication %s: %w", name, err)
	}
	return nil
}

func (p *Publisher) sync(ctx context.Context, dir *os.File, label string) error {
	return p.boundary(ctx, "fsync:"+label, dir.Sync)
}

func checkPublisherDirectory(fd int, uid uint32, private bool) error {
	var stat unix.Stat_t
	var fs unix.Statfs_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return fmt.Errorf("inspect publication directory metadata: %w", err)
	}
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return fmt.Errorf("identify publication directory filesystem: %w", err)
	}
	if stat.Uid != uid || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Mode&0o022 != 0 ||
		stat.Mode&0o7000 != 0 || private && stat.Mode&0o777 != 0o700 || fs.Type == unix.AUTOFS_SUPER_MAGIC {
		return fmt.Errorf("%w: directory owner=%d mode=%o filesystem=%x", ErrOwnership, stat.Uid, stat.Mode, fs.Type)
	}
	return nil
}

func (p *Publisher) directory(ctx context.Context, logical string, create, private bool) (_ *os.File, _ bool, err error) {
	if !canonicalAbsolute(logical) {
		return nil, false, ErrPolicy
	}
	fd, err := unix.FcntlInt(p.root.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, false, fmt.Errorf("duplicate publication root descriptor: %w", err)
	}
	defer func() {
		if fd >= 0 {
			err = errors.Join(err, unix.Close(fd))
		}
	}()
	parts := strings.Split(logical[1:], "/")
	var created bool
	for i, part := range parts {
		mode := uint32(modeDirPublic)
		last := i == len(parts)-1
		if private && last {
			mode = 0o700
		}
		next, made, openErr := p.openDirectoryComponent(ctx, fd, part, logical, create, mode)
		if openErr != nil {
			return nil, false, openErr
		}
		created = last && made
		closeErr := unix.Close(fd)
		fd = next
		if closeErr != nil {
			return nil, false, fmt.Errorf("close publication parent descriptor: %w", closeErr)
		}
	}
	if directoryCheckErr := checkPublisherDirectory(fd, p.paths.uid, private); directoryCheckErr != nil {
		return nil, false, directoryCheckErr
	}
	readFD, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, false, fmt.Errorf("reopen pinned publication directory: %w", err)
	}
	return os.NewFile(uintptr(readFD), logical), created, nil
}

func (p *Publisher) openDirectoryComponent(ctx context.Context, fd int, part, logical string, create bool, mode uint32) (int, bool, error) {
	if err := ctx.Err(); err != nil {
		return -1, false, fmt.Errorf("walk publication directory: %w", err)
	}
	if err := checkPublisherDirectory(fd, p.paths.uid, false); err != nil {
		return -1, false, err
	}
	const flags = unix.O_PATH | unix.O_NOFOLLOW | unix.O_DIRECTORY | unix.O_CLOEXEC
	next, err := unix.Openat(fd, part, flags, 0)
	if err == nil {
		return next, false, nil
	}
	if !create || !errors.Is(err, unix.ENOENT) {
		return -1, false, fmt.Errorf("open publication directory component: %w", err)
	}
	if boundaryErr := p.boundary(ctx, "mkdir:"+logical, func() error { return unix.Mkdirat(fd, part, mode) }); boundaryErr != nil {
		return -1, false, boundaryErr
	}
	readParent, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, false, fmt.Errorf("open publication parent directory for sync: %w", err)
	}
	parent := os.NewFile(uintptr(readParent), part)
	if syncErr := errors.Join(p.sync(ctx, parent, logical+":parent"), parent.Close()); syncErr != nil {
		return -1, false, syncErr
	}
	next, err = unix.Openat(fd, part, flags, 0)
	if err != nil {
		return -1, false, fmt.Errorf("open publication directory component: %w", err)
	}
	return next, true, nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, fmt.Errorf("read publication data: %w", err)
	}
	// Preserve the underlying Reader's EOF and partial-read contract.
	n, err := r.reader.Read(b)
	if err == nil {
		return n, nil
	}
	if err == io.EOF {
		return n, io.EOF
	}
	return n, fmt.Errorf("read publication stream: %w", err)
}

func (p *Publisher) read(ctx context.Context, dir *os.File, name string, mode uint32, maximum int) (_ diskEntry, err error) {
	var result diskEntry
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return result, nil
	}
	if err != nil {
		return result, fmt.Errorf("open publication entry for inspection: %w", err)
	}
	defer func() { err = errors.Join(err, unix.Close(fd)) }()
	if fstatErr := unix.Fstat(fd, &result.stat); fstatErr != nil {
		return result, fmt.Errorf("inspect publication entry metadata: %w", fstatErr)
	}
	if result.stat.Uid != p.paths.uid || result.stat.Nlink != 1 {
		return result, ErrOwnership
	}
	result.exists = true
	if mode == 0 {
		result.link, err = readPublicationLink(fd, result.stat.Mode)
		return result, err
	}
	if result.stat.Mode != unix.S_IFREG|mode || result.stat.Size < 0 || result.stat.Size > int64(maximum) {
		return result, ErrOwnership
	}
	var fs unix.Statfs_t
	if fstatfsErr := unix.Fstatfs(fd, &fs); fstatfsErr != nil {
		return result, fmt.Errorf("identify publication entry filesystem: %w", fstatfsErr)
	}
	if fs.Type == unix.AUTOFS_SUPER_MAGIC {
		return result, ErrOwnership
	}
	readFD, err := unix.Open("/proc/self/fd/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return result, fmt.Errorf("reopen pinned publication file: %w", err)
	}
	file := os.NewFile(uintptr(readFD), name)
	defer func() { err = errors.Join(err, file.Close()) }()
	result.data, err = io.ReadAll(io.LimitReader(contextReader{ctx, file}, int64(maximum)+1))
	if err != nil {
		return result, &operationError{"read publication file contents", err}
	}
	if len(result.data) > maximum {
		return result, ErrLimit
	}
	if int64(len(result.data)) != result.stat.Size {
		return result, ErrOwnership
	}
	return result, nil
}

func readPublicationLink(fd int, mode uint32) (string, error) {
	if mode&unix.S_IFMT != unix.S_IFLNK {
		return "", ErrOwnership
	}
	buf := make([]byte, 4096)
	n, err := unix.Readlinkat(fd, "", buf)
	if err != nil {
		return "", fmt.Errorf("read publication symlink target: %w", err)
	}
	if n == len(buf) {
		return "", ErrLimit
	}
	return string(buf[:n]), nil
}

func (p *Publisher) exists(dir *os.File, name string) (bool, error) {
	var stat unix.Stat_t
	err := unix.Fstatat(int(dir.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check publication entry existence: %w", err)
	}
	return true, nil
}

func (p *Publisher) write(ctx context.Context, dir *os.File, name string, body []byte, mode uint32) (err error) {
	fd := -1
	err = p.boundary(ctx, "create:"+name, func() error {
		var operationErr error
		fd, operationErr = unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
		if operationErr != nil {
			return fmt.Errorf("create exclusive publication file: %w", operationErr)
		}
		return nil
	})
	if fd < 0 {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { err = errors.Join(err, file.Close()) }()
	if err != nil {
		return err
	}
	if err = p.boundary(ctx, "chmod:"+name, func() error { return unix.Fchmod(fd, mode) }); err != nil {
		return err
	}
	for len(body) != 0 {
		n := min(len(body), 32768)
		err = p.boundary(ctx, "write:"+name, func() error {
			written, writeErr := file.Write(body[:n])
			if writeErr == nil && written != n {
				writeErr = io.ErrShortWrite
			}
			return writeErr
		})
		if err != nil {
			return err
		}
		body = body[n:]
	}
	return p.sync(ctx, file, name)
}

func (p *Publisher) unlink(ctx context.Context, dir *os.File, name string, directory bool) error {
	flag := 0
	if directory {
		flag = unix.AT_REMOVEDIR
	}
	return p.boundary(ctx, "delete:"+name, func() error { return unix.Unlinkat(int(dir.Fd()), name, flag) })
}

func (p *Publisher) privateWrite(ctx context.Context, name string, value any, maximum int) error {
	body, err := json.Marshal(value)
	if err != nil {
		return &operationError{"encode private publication state", err}
	}
	if len(body) > maximum {
		return ErrLimit
	}
	temp := "." + name + ".next"
	if err := p.write(ctx, p.state, temp, body, modeFileSecret); err != nil {
		return err
	}
	if err := p.boundary(ctx, "rename:"+name, func() error {
		if p.lock != nil {
			if err := p.lease(ctx); err != nil {
				return err
			}
		}
		flag, err := p.privateRenameFlag(ctx, name)
		if err != nil {
			return err
		}
		return unix.Renameat2(int(p.state.Fd()), temp, int(p.state.Fd()), name, flag)
	}); err != nil {
		return err
	}
	return p.sync(ctx, p.state, name+":directory")
}

func (p *Publisher) privateRenameFlag(ctx context.Context, name string) (uint, error) {
	switch name {
	case "pending.json":
		onDisk, _, err := p.loadJournal(ctx)
		if err != nil {
			return 0, err
		}
		if (p.pending == nil) != (onDisk == nil) {
			return 0, ErrOwnership
		}
		if onDisk == nil {
			return unix.RENAME_NOREPLACE, nil
		}
		return 0, comparePrivateState(*onDisk, *p.pending)
	case "manifest.json":
		return p.manifestRenameFlag(ctx)
	default:
		return 0, ErrPolicy
	}
}

func (p *Publisher) manifestRenameFlag(ctx context.Context) (uint, error) {
	exists, err := p.exists(p.state, "manifest.json")
	if err != nil {
		return 0, err
	}
	if !exists && p.current.Version != 0 {
		return 0, ErrOwnership
	}
	if !exists {
		return unix.RENAME_NOREPLACE, nil
	}
	current, err := p.loadManifest(ctx)
	if err != nil {
		return 0, err
	}
	return 0, comparePrivateState(current, p.current)
}

func comparePrivateState(actual, expected any) error {
	a, err := digest(actual)
	if err != nil {
		return err
	}
	b, err := digest(expected)
	if err != nil {
		return err
	}
	if a != b {
		return ErrOwnership
	}
	return nil
}

func strictJSON(body []byte, out any) error {
	// Token traversal catches duplicate members that DisallowUnknownFields
	// alone accepts. State decoding is bounded before either pass.
	if err := checkJSONMembers(json.NewDecoder(bytes.NewReader(body))); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return &operationError{"decode publication state fields", err}
	}
	if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrRecoveryRequired
	}
	return nil
}

type jsonMemberFrame struct {
	object, key bool
	names       map[string]bool
}

func checkJSONMembers(d *json.Decoder) error {
	stack := []jsonMemberFrame{}
	for {
		token, err := d.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return &operationError{"parse publication state JSON", err}
		}
		if len(stack) > 64 {
			return ErrLimit
		}
		stack, err = trackJSONMember(stack, token)
		if err != nil {
			return err
		}
	}
}

func trackJSONMember(stack []jsonMemberFrame, token json.Token) ([]jsonMemberFrame, error) {
	inObject := len(stack) > 0 && stack[len(stack)-1].object
	if delim, ok := token.(json.Delim); ok {
		switch delim {
		case '{', '[':
			if inObject {
				stack[len(stack)-1].key = true
			}
			return append(stack, jsonMemberFrame{object: delim == '{', key: delim == '{', names: make(map[string]bool)}), nil
		case '}', ']':
			if len(stack) == 0 {
				return nil, ErrRecoveryRequired
			}
			return stack[:len(stack)-1], nil
		}
		return stack, nil
	}
	if !inObject {
		return stack, nil
	}
	return stack, stack[len(stack)-1].accept(token)
}

func (f *jsonMemberFrame) accept(token json.Token) error {
	if !f.key {
		f.key = true
		return nil
	}
	name, ok := token.(string)
	if !ok || f.names[name] {
		return ErrRecoveryRequired
	}
	if len(f.names) >= 64 {
		return ErrLimit
	}
	f.names[name] = true
	f.key = false
	return nil
}

func (p *Publisher) loadManifest(ctx context.Context) (Manifest, error) {
	entry, err := p.read(ctx, p.state, "manifest.json", modeFileSecret, MaxManifestBytes)
	if err != nil || !entry.exists {
		return Manifest{}, errors.Join(ErrRecoveryRequired, err)
	}
	var doc manifestDocument
	if strictJSONErr := strictJSON(entry.data, &doc); strictJSONErr != nil {
		return Manifest{}, errors.Join(ErrRecoveryRequired, &operationError{"decode private manifest", strictJSONErr})
	}
	sum, err := digest(doc.Manifest)
	if err != nil || sum != doc.Checksum {
		return Manifest{}, ErrRecoveryRequired
	}
	if err := validateManifest(ctx, doc.Manifest); err != nil {
		return Manifest{}, err
	}
	return doc.Manifest, nil
}

func (p *Publisher) loadJournal(ctx context.Context) (*publicationJournal, bool, error) {
	entry, err := p.read(ctx, p.state, "pending.json", modeFileSecret, MaxJournalBytes)
	if err != nil {
		return nil, false, err
	}
	if !entry.exists {
		return nil, false, nil
	}
	var doc journalDocument
	if journalDecodeErr := strictJSON(entry.data, &doc); journalDecodeErr != nil {
		return nil, false, errors.Join(ErrRecoveryRequired, &operationError{"decode private journal", journalDecodeErr})
	}
	sum, err := digest(doc.Journal)
	if err != nil || sum != doc.Checksum || doc.Journal.Version != 1 || !validTransactionID(doc.Journal.ID) {
		return nil, false, ErrRecoveryRequired
	}
	if validationErr := validateJournal(ctx, &doc.Journal); validationErr != nil {
		return nil, false, validationErr
	}
	return &doc.Journal, true, nil
}

func validateJournal(ctx context.Context, journal *publicationJournal) error {
	if err := validateManifest(ctx, journal.Old); err != nil {
		return err
	}
	if err := validatePendingManifest(ctx, journal.New, true); err != nil {
		return err
	}
	if journal.Exposed && !journal.Verified {
		return ErrRecoveryRequired
	}
	stage := journal.Stage
	if stage != (ArtifactIdentity{}) && (stage.Path != UnitDirectory+"/"+stageName(journal.ID) || stage.Inode == 0 || stage.Device == 0) {
		return ErrRecoveryRequired
	}
	if journal.Verified {
		if changes(journal.Old, journal.New).Changed && stage == (ArtifactIdentity{}) {
			return ErrRecoveryRequired
		}
		if err := validateManifest(ctx, journal.New); err != nil {
			return err
		}
	}
	if journal.New.Serial != journal.Old.Serial+1 || journal.Old.Serial == ^uint64(0) {
		return ErrRecoveryRequired
	}
	return nil
}

func validTransactionID(id string) bool {
	if len(id) != 32 {
		return false
	}
	data, err := hex.DecodeString(id)
	return err == nil && len(data) == 16 && strings.ToLower(id) == id
}

func transactionID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("generate publication transaction ID: %w", err)
	}
	return hex.EncodeToString(id[:]), nil
}
