package smb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	smb2 "github.com/oiweiwei/go-smb2.fork"

	"github.com/otuschhoff/adbind/ad/gpo"
	"github.com/otuschhoff/adbind/ad/kerberos"
	krbclient "github.com/otuschhoff/gokrb5/v9/client"
)

const (
	// DefaultPort is the standard TCP port for SMB2/3.
	DefaultPort = 445
	// DefaultShare is the standard Active Directory SYSVOL share name.
	DefaultShare = "SYSVOL"

	cifsSPNPrefix           = "cifs/"
	defaultDialTimeout      = 10 * time.Second
	defaultHandshakeTimeout = 15 * time.Second
	defaultCloseTimeout     = 2 * time.Second
	defaultFilePerm         = 0o644
	defaultDirPerm          = 0o755
	maxReadPrealloc         = 1 << 20
	dirReadBatchSize        = 128
	maxReadDirEntries       = 16384
	maxEmptyDirBatches      = 64
	maxSMBPathBytes         = 4096
	smb300Dialect           = 0x0300
	invalidSMBPathChars     = `*?<>"|`
)

//nolint:gochecknoglobals // Shared default dialer avoids allocating a net.Dialer per SMB Dial call.
var defaultNetDialer = net.Dialer{Timeout: defaultDialTimeout}

// Compile-time assertions that *Store satisfies both gpo.FileStore and
// gpo.MutableFileStore.
var (
	_ gpo.FileStore              = (*Store)(nil)
	_ gpo.MutableFileStore       = (*Store)(nil)
	_ gpo.BoundedDirectoryReader = (*Store)(nil)
)

// Options configures a direct SMB2/3 SYSVOL connection via [Dial].
// Exactly one of Credentials or Kerberos must be provided.
type Options struct {
	// Host is the target Domain Controller hostname or FQDN (required).
	Host string
	// Port is the SMB TCP port. Defaults to [DefaultPort] (445).
	Port int
	// Share is the SMB share name to mount. Defaults to [DefaultShare] ("SYSVOL").
	Share string
	// SPN optionally overrides the Kerberos service principal name.
	// Defaults to "cifs/" + Host.
	SPN string
	// Credentials supplies an ad/kerberos credential owner (preferred, such as
	// adClient.Credentials()). Mutually exclusive with Kerberos.
	Credentials *kerberos.Credentials
	// Kerberos supplies a raw gokrb5/v9 client when integrating with an
	// external Kerberos credential manager. Mutually exclusive with Credentials.
	Kerberos *krbclient.Client
	// DialContext optionally overrides TCP dialing.
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
	// RequireEncryption requires at least SMB 3.0 (rejecting SMB 2.x dialect
	// downgrades) and requests SMB3 message encryption during negotiation.
	// Note that go-smb2 negotiates encryption within SMB 3.x based on server
	// encryption capabilities. Message signing is always required.
	RequireEncryption bool
}

// Store implements [gpo.FileStore] and [gpo.MutableFileStore] over an SMB2/3
// share (typically SYSVOL).
type Store struct {
	mu      sync.Mutex
	share   *smb2.Share
	session *smb2.Session
	conn    net.Conn
	drained chan struct{}
	active  int
	owned   bool
	closed  bool
}

// WrapShare adapts an externally managed [*smb2.Share] to [gpo.FileStore] and
// [gpo.MutableFileStore]. Calling [Store.Close] on a wrapped share marks the
// adapter closed and waits boundedly for in-flight Store calls without
// unmounting the caller-owned share. Passing a nil share returns a closed Store.
func WrapShare(share *smb2.Share) *Store {
	return &Store{share: share, owned: false, closed: share == nil}
}

func normalizeDialOptions(opts Options) (string, int, string, string, error) {
	if strings.ContainsFunc(opts.Host, unicode.IsControl) {
		return "", 0, "", "", fmt.Errorf("smb: host %q contains control character", opts.Host)
	}
	host := strings.TrimSpace(opts.Host)
	if host == "" {
		return "", 0, "", "", errors.New("smb: host is required")
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		if unwrapped := host[1 : len(host)-1]; net.ParseIP(unwrapped) != nil {
			host = unwrapped
		}
	}
	if strings.ContainsAny(host, `/\`) || strings.ContainsFunc(host, unicode.IsSpace) {
		return "", 0, "", "", fmt.Errorf("smb: invalid host %q", opts.Host)
	}
	// Reject host:port mistakes on DNS/IPv4 hosts so SPNs ("cifs/" + host) and
	// net.JoinHostPort are never silently corrupted, while allowing bare IPv6.
	if strings.ContainsRune(host, ':') && net.ParseIP(host) == nil {
		return "", 0, "", "", fmt.Errorf("smb: host %q must not include a port", opts.Host)
	}
	port := opts.Port
	if port == 0 {
		port = DefaultPort
	}
	if port < 1 || port > math.MaxUint16 {
		return "", 0, "", "", fmt.Errorf("smb: invalid port %d", port)
	}
	if strings.ContainsFunc(opts.Share, unicode.IsControl) {
		return "", 0, "", "", fmt.Errorf("smb: share %q contains control character", opts.Share)
	}
	shareName := strings.TrimSpace(opts.Share)
	if shareName == "" {
		shareName = DefaultShare
	}
	if strings.ContainsAny(shareName, `/\`) {
		return "", 0, "", "", fmt.Errorf("smb: share %q must not contain path separators", shareName)
	}
	if strings.ContainsFunc(opts.SPN, unicode.IsControl) {
		return "", 0, "", "", fmt.Errorf("smb: SPN %q contains control character", opts.SPN)
	}
	spn := strings.TrimSpace(opts.SPN)
	if spn == "" {
		spn = cifsSPNPrefix + host
	}
	return host, port, shareName, spn, nil
}

// Dial connects to an SMB2/3 share using Kerberos authentication with SMB
// signing required and returns a [*Store] implementing [gpo.FileStore] and
// [gpo.MutableFileStore]. Callers must call [Store.Close] when finished.
func Dial(ctx context.Context, opts Options) (*Store, error) {
	if ctx == nil {
		return nil, errors.New("smb: context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("smb: dial canceled: %w", err)
	}
	host, port, shareName, spn, err := normalizeDialOptions(opts)
	if err != nil {
		return nil, err
	}

	// Enforce a bounded handshake budget when the caller supplies an unbounded
	// context so stalled SMB2 negotiate/session-setup/tree-connect steps cannot
	// pin a Kerberos credential lease indefinitely.
	dialCtx := ctx
	var cancelHandshake context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		dialCtx, cancelHandshake = context.WithTimeout(ctx, defaultHandshakeTimeout)
		defer cancelHandshake()
	}

	initiator, releaseAuth, err := buildInitiator(dialCtx, opts, spn)
	if err != nil {
		return nil, err
	}
	// SMB2 derives its signing and encryption keys during DialContext and
	// never touches the initiator afterward, so release the Kerberos lease
	// and SPNEGO context as soon as Dial returns.
	defer releaseAuth()

	dialFn := opts.DialContext
	if dialFn == nil {
		dialFn = defaultNetDialer.DialContext
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := dialFn(dialCtx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("smb: dial %s: %w", addr, err)
	}
	if conn == nil {
		return nil, errors.New("smb: dialer returned nil connection")
	}

	stopCancel := context.AfterFunc(dialCtx, func() {
		_ = conn.Close()
	})
	// context.AfterFunc guarantees stopCancel is safe and idempotent across
	// multiple calls; deferring it directly avoids extra tracking state.
	defer func() {
		stopCancel()
	}()

	session, err := negotiateSMBSession(dialCtx, conn, initiator, host, opts.RequireEncryption, stopCancel)
	if err != nil {
		return nil, err
	}

	// Pass an explicit \\<host>\<share> UNC path rather than a bare share name:
	// go-smb2 otherwise expands bare names via tcpConn.RemoteAddr().String()
	// (\\<ip>:<port>\<share>), which Windows DCs with SmbServerNameHardeningLevel
	// reject in SMB2_TREE_CONNECT ([MS-SMB2] §2.2.9).
	uncPath := `\\` + host + `\` + shareName
	share, err := session.WithContext(dialCtx).Mount(uncPath)
	if err != nil {
		connClosed := !stopCancel()
		_ = closeSMBResources(dialCtx, nil, session, conn, connClosed)
		return nil, fmt.Errorf("smb: mount %s: %w", uncPath, err)
	}

	// Ensure cancellation did not race with Mount and close conn via AfterFunc
	// before returning ownership of the Store to the caller.
	connClosed := !stopCancel()
	if connClosed || dialCtx.Err() != nil {
		_ = closeSMBResources(dialCtx, share, session, conn, connClosed)
		if err := dialCtx.Err(); err != nil {
			return nil, fmt.Errorf("smb: mount %s: %w", uncPath, err)
		}
		return nil, fmt.Errorf("smb: mount %s: %w", uncPath, context.Canceled)
	}

	// Clear any connect-phase deadline that a custom DialContext may have set on
	// conn so subsequent Store reads and writes are governed by per-call contexts.
	_ = conn.SetDeadline(time.Time{})

	return &Store{
		share:   share,
		session: session,
		conn:    conn,
		owned:   true,
	}, nil
}

func negotiateSMBSession(
	ctx context.Context,
	conn net.Conn,
	initiator *kerberos.SPNEGOContext,
	host string,
	requireEncryption bool,
	stopCancel func() bool,
) (*smb2.Session, error) {
	dialer := &smb2.Dialer{
		Initiator: initiator,
		Negotiator: smb2.Negotiator{
			RequireMessageSigning: true,
			UseMessageEncryption:  requireEncryption,
		},
	}
	session, err := dialer.DialContext(ctx, conn)
	if err != nil {
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("smb: session setup on %s: %w", host, err)
	}
	if requireEncryption && session.NegotiatedDialect() < smb300Dialect {
		connClosed := !stopCancel()
		_ = closeSMBResources(ctx, nil, session, conn, connClosed)
		return nil, fmt.Errorf(
			"smb: server %s negotiated dialect 0x%04x below SMB 3.0 while encryption is required",
			host,
			session.NegotiatedDialect(),
		)
	}
	return session, nil
}

// closeSMBResources unmounts, logs off, and closes SMB resources under a bounded
// detached timeout so teardown completes even when the caller context is canceled.
// When connClosed is true (for example context.AfterFunc already closed conn),
// wire-level Umount/Logoff RPCs are skipped because the transport is already dead.
func closeSMBResources(
	ctx context.Context,
	share *smb2.Share,
	session *smb2.Session,
	conn net.Conn,
	connClosed bool,
) error {
	if connClosed {
		if conn != nil {
			if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				return fmt.Errorf("smb: close connection: %w", err)
			}
		}
		return nil
	}
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCloseTimeout)
	defer cancel()
	if conn != nil {
		// Bound underlying socket reads/writes so go-smb2's background sender/receiver
		// goroutines cannot stall past defaultCloseTimeout on a half-open TCP socket.
		_ = conn.SetDeadline(time.Now().Add(defaultCloseTimeout))
	}

	var errs []error
	if share != nil {
		if err := share.WithContext(closeCtx).Umount(); err != nil {
			errs = append(errs, fmt.Errorf("smb: unmount share: %w", err))
		}
	}
	if session != nil {
		if err := session.WithContext(closeCtx).Logoff(); err != nil {
			errs = append(errs, fmt.Errorf("smb: logoff session: %w", err))
		}
	}
	if conn != nil {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, fmt.Errorf("smb: close connection: %w", err))
		}
	}
	return errors.Join(errs...)
}

func buildInitiator(ctx context.Context, opts Options, spn string) (*kerberos.SPNEGOContext, func(), error) {
	if opts.Credentials != nil && opts.Kerberos != nil {
		return nil, nil, errors.New("smb: specify either Credentials or Kerberos, not both")
	}
	if opts.Credentials == nil && opts.Kerberos == nil {
		return nil, nil, errors.New("smb: either Credentials or Kerberos is required")
	}
	if opts.Credentials != nil {
		lease, err := opts.Credentials.Acquire(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("smb: acquire kerberos lease: %w", err)
		}
		spnegoCtx, err := lease.NewSPNEGOContext(ctx, spn)
		if err != nil {
			lease.Release()
			return nil, nil, fmt.Errorf("smb: create kerberos SPNEGO context for %s: %w", spn, err)
		}
		return spnegoCtx, func() {
			_ = spnegoCtx.Delete()
			lease.Release()
		}, nil
	}
	spnegoCtx, err := kerberos.NewSPNEGOContextFromClient(ctx, opts.Kerberos, spn)
	if err != nil {
		return nil, nil, fmt.Errorf("smb: create kerberos SPNEGO context for %s: %w", spn, err)
	}
	return spnegoCtx, func() { _ = spnegoCtx.Delete() }, nil
}

func (s *Store) isClosed() bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	closed := s.closed || s.share == nil
	s.mu.Unlock()
	return closed
}

// Close unmounts the share, logs off the SMB session, and closes the TCP
// connection after waiting up to defaultCloseTimeout for any in-flight Store
// operations to complete. It is safe to call Close multiple times.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	owned := s.owned
	share, session, conn := s.share, s.session, s.conn
	s.share, s.session, s.conn = nil, nil, nil
	var waitCh chan struct{}
	if s.active > 0 {
		s.drained = make(chan struct{})
		waitCh = s.drained
	}
	s.mu.Unlock()

	timedOut := false
	if waitCh != nil {
		timer := time.NewTimer(defaultCloseTimeout)
		select {
		case <-waitCh:
		case <-timer.C:
			timedOut = true
		}
		timer.Stop()
	}

	if !owned {
		return nil
	}
	// If in-flight RPCs failed to finish within defaultCloseTimeout, skip wire
	// Umount/Logoff RPCs and close conn immediately so Close never stalls for a
	// second timeout window and stuck callers unblock right away.
	return closeSMBResources(context.Background(), share, session, conn, timedOut)
}

func (s *Store) beginShareOp(ctx context.Context, relPath string) (*smb2.Share, string, error) {
	if s == nil {
		return nil, "", errors.New("smb: store is nil")
	}
	if ctx == nil {
		return nil, "", errors.New("smb: context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, "", fmt.Errorf("smb: context canceled: %w", err)
	}
	smbPath, err := normalizeSMBPath(relPath)
	if err != nil {
		return nil, "", err
	}
	s.mu.Lock()
	if s.closed || s.share == nil {
		s.mu.Unlock()
		return nil, "", errors.New("smb: store is closed")
	}
	s.active++
	share := s.share
	s.mu.Unlock()
	return share.WithContext(ctx), smbPath, nil
}

func (s *Store) endShareOp() {
	s.mu.Lock()
	s.active--
	if s.closed && s.active == 0 && s.drained != nil {
		close(s.drained)
		s.drained = nil
	}
	s.mu.Unlock()
}

// ReadDir lists the immediate entries in relPath on the mounted share,
// bounded to maxReadDirEntries and sorted deterministically by name.
func (s *Store) ReadDir(ctx context.Context, relPath string) ([]gpo.DirEntry, error) {
	return s.ReadDirLimit(ctx, relPath, maxReadDirEntries)
}

// ReadDirLimit lists at most limit immediate entries on the mounted share.
func (s *Store) ReadDirLimit(ctx context.Context, relPath string, limit int) ([]gpo.DirEntry, error) {
	if limit <= 0 {
		return nil, errors.New("smb: directory limit must be positive")
	}
	share, smbPath, err := s.beginShareOp(ctx, relPath)
	if err != nil {
		return nil, err
	}
	defer s.endShareOp()
	file, err := share.Open(smbPath)
	if err != nil {
		return nil, fmt.Errorf("smb: open directory %q: %w", relPath, err)
	}
	defer func() { _ = file.Close() }()
	entries := make([]gpo.DirEntry, 0, min(limit, dirReadBatchSize))
	emptyBatches := 0
	for len(entries) < limit {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("smb: read directory %q: %w", relPath, err)
		}
		infos, readErr := file.Readdir(min(limit-len(entries), dirReadBatchSize))
		before := len(entries)
		entries = appendFilteredDirEntries(entries, infos, limit)
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("smb: readdir %q: %w", relPath, readErr)
		}
		if len(infos) == 0 {
			break
		}
		if len(entries) == before {
			emptyBatches++
			if emptyBatches >= maxEmptyDirBatches {
				return nil, fmt.Errorf("smb: readdir %q exceeded non-progress batch limit", relPath)
			}
		} else {
			emptyBatches = 0
		}
	}
	slices.SortFunc(entries, func(a, b gpo.DirEntry) int { return strings.Compare(a.Name, b.Name) })
	return entries, nil
}

func appendFilteredDirEntries(entries []gpo.DirEntry, infos []fs.FileInfo, limit int) []gpo.DirEntry {
	for i := 0; i < len(infos) && len(entries) < limit; i++ {
		info := infos[i]
		if info == nil || info.Name() == "." || info.Name() == ".." {
			continue
		}
		entries = append(entries, gpo.DirEntry{Name: info.Name(), IsDir: info.IsDir()})
	}
	return entries
}

// ReadFile reads the contents of relPath on the mounted share (bounded to
// [gpo.MaxSYSVOLFileBytes]).
func (s *Store) ReadFile(ctx context.Context, relPath string) ([]byte, error) {
	share, smbPath, err := s.beginShareOp(ctx, relPath)
	if err != nil {
		return nil, err
	}
	defer s.endShareOp()
	file, err := share.Open(smbPath)
	if err != nil {
		return nil, fmt.Errorf("smb: open %q: %w", relPath, err)
	}
	defer func() { _ = file.Close() }()

	var buf bytes.Buffer
	if info, statErr := file.Stat(); statErr == nil && info != nil {
		if info.IsDir() {
			return nil, fmt.Errorf("smb: read %q: path is a directory", relPath)
		}
		if info.Size() > gpo.MaxSYSVOLFileBytes {
			return nil, fmt.Errorf("smb: file %q exceeds %d-byte limit", relPath, gpo.MaxSYSVOLFileBytes)
		}
		if info.Size() > 0 {
			// Floor preallocation at bytes.MinRead (512 B) because bytes.Buffer.ReadFrom
			// always grows by at least bytes.MinRead on its first read; flooring avoids an
			// immediate second heap allocation for small SYSVOL files (such as GPT.INI)
			// while keeping the returned slice on the heap where it outlives ReadFile.
			buf.Grow(max(int(min(info.Size()+1, maxReadPrealloc)), bytes.MinRead))
		}
	}
	if _, err := io.Copy(&buf, io.LimitReader(file, gpo.MaxSYSVOLFileBytes+1)); err != nil {
		return nil, fmt.Errorf("smb: read %q: %w", relPath, err)
	}
	if buf.Len() > gpo.MaxSYSVOLFileBytes {
		return nil, fmt.Errorf("smb: file %q exceeds %d-byte limit", relPath, gpo.MaxSYSVOLFileBytes)
	}
	return buf.Bytes(), nil
}

// WriteFile writes data to relPath on the mounted share, creating any missing
// parent directories on demand. Writes are bounded to [gpo.MaxSYSVOLFileBytes].
// Note that go-smb2 overwrites existing files in place (FILE_OVERWRITE_IF)
// because smb2.Share.Rename sets ReplaceIfExists=0.
func (s *Store) WriteFile(ctx context.Context, relPath string, data []byte) error {
	if len(data) > gpo.MaxSYSVOLFileBytes {
		return fmt.Errorf("smb: write %q exceeds %d-byte limit", relPath, gpo.MaxSYSVOLFileBytes)
	}
	share, smbPath, err := s.beginShareOp(ctx, relPath)
	if err != nil {
		return err
	}
	defer s.endShareOp()

	// Attempt WriteFile directly first to avoid 2 extra SMB2 Stat round-trips
	// inside Share.MkdirAll when parent directories (Machine\, User\) already exist.
	writeErr := share.WriteFile(smbPath, data, defaultFilePerm)
	if writeErr == nil {
		return nil
	}
	idx := strings.LastIndexByte(smbPath, '\\')
	if !errors.Is(writeErr, fs.ErrNotExist) || idx <= 0 {
		return fmt.Errorf("smb: write %q: %w", relPath, writeErr)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("smb: write %q canceled: %w", relPath, err)
	}
	dir := smbPath[:idx]
	if mkdirErr := share.MkdirAll(dir, defaultDirPerm); mkdirErr != nil {
		return fmt.Errorf("smb: mkdir %q: %w", dir, mkdirErr)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("smb: write %q canceled: %w", relPath, err)
	}
	if retryErr := share.WriteFile(smbPath, data, defaultFilePerm); retryErr != nil {
		return fmt.Errorf("smb: write %q: %w", relPath, retryErr)
	}
	return nil
}

// Remove deletes the file at relPath on the mounted share.
func (s *Store) Remove(ctx context.Context, relPath string) error {
	share, smbPath, err := s.beginShareOp(ctx, relPath)
	if err != nil {
		return err
	}
	defer s.endShareOp()
	if err := share.Remove(smbPath); err != nil {
		return fmt.Errorf("smb: remove %q: %w", relPath, err)
	}
	return nil
}

func normalizeSMBPath(relPath string) (string, error) {
	if len(relPath) > maxSMBPathBytes {
		return "", fmt.Errorf("smb: path exceeds %d-byte limit", maxSMBPathBytes)
	}
	// Reject control characters before TrimSpace so leading/trailing \r, \n, \t are never silently stripped.
	if strings.ContainsFunc(relPath, unicode.IsControl) {
		return "", fmt.Errorf("smb: path %q contains control character", relPath)
	}
	cleaned := strings.TrimSpace(relPath)
	if strings.ContainsRune(cleaned, ':') {
		return "", fmt.Errorf("smb: path %q must be relative without drive/stream specifier", relPath)
	}
	if strings.ContainsAny(cleaned, invalidSMBPathChars) {
		return "", fmt.Errorf("smb: path %q contains invalid wildcard or NTFS character", relPath)
	}
	if isCanonicalSMBPath(cleaned) {
		return cleaned, nil
	}
	if strings.ContainsRune(cleaned, '\\') {
		cleaned = strings.ReplaceAll(cleaned, "\\", "/")
	}
	cleaned = strings.TrimLeft(cleaned, "/")
	if cleaned == "" || cleaned == "." {
		return "", errors.New("smb: path is empty")
	}
	for seg := range strings.SplitSeq(cleaned, "/") {
		if seg == ".." {
			return "", fmt.Errorf("smb: path %q contains parent traversal", relPath)
		}
	}
	norm := path.Clean(cleaned)
	if norm == "." || norm == ".." || strings.HasPrefix(norm, "../") {
		return "", fmt.Errorf("smb: invalid relative path %q", relPath)
	}
	return strings.ReplaceAll(norm, "/", "\\"), nil
}

// isCanonicalSMBPath reports whether s is already a non-empty, relative
// backslash-separated SMB path free of '/', '.', '..', or empty segments,
// allowing normalizeSMBPath to return s without allocating.
func isCanonicalSMBPath(s string) bool {
	if s == "" || s[0] == '\\' || s[len(s)-1] == '\\' || strings.ContainsRune(s, '/') {
		return false
	}
	for seg := range strings.SplitSeq(s, "\\") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}
