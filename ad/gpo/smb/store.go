package smb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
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

	cifsSPNPrefix       = "cifs/"
	defaultDialTimeout  = 10 * time.Second
	defaultCloseTimeout = 2 * time.Second
	defaultFilePerm     = 0o644
	defaultDirPerm      = 0o755
	maxReadPrealloc     = 1 << 20
)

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
	// RequireEncryption enables SMB3 message encryption when supported by the
	// server. Message signing is always required.
	RequireEncryption bool
}

// Store implements [gpo.FileStore] and [gpo.MutableFileStore] over an SMB2/3
// share (typically SYSVOL).
type Store struct {
	mu      sync.Mutex
	share   *smb2.Share
	session *smb2.Session
	conn    net.Conn
	owned   bool
	closed  bool
}

// WrapShare adapts an externally managed [*smb2.Share] to [gpo.FileStore] and
// [gpo.MutableFileStore]. Calling [Store.Close] on a wrapped share is a no-op
// because the caller retains ownership of the underlying share and session.
func WrapShare(share *smb2.Share) *Store {
	return &Store{share: share, owned: false}
}

// Dial connects to an SMB2/3 share using Kerberos authentication with SMB
// signing required and returns a [*Store] implementing [gpo.FileStore] and
// [gpo.MutableFileStore]. Callers must call [Store.Close] when finished.
func Dial(ctx context.Context, opts Options) (*Store, error) {
	if ctx == nil {
		return nil, errors.New("smb: context is required")
	}
	host := strings.TrimSpace(opts.Host)
	if host == "" {
		return nil, errors.New("smb: host is required")
	}
	port := opts.Port
	if port == 0 {
		port = DefaultPort
	}
	if port < 1 || port > math.MaxUint16 {
		return nil, fmt.Errorf("smb: invalid port %d", port)
	}
	shareName := strings.TrimSpace(opts.Share)
	if shareName == "" {
		shareName = DefaultShare
	}
	spn := strings.TrimSpace(opts.SPN)
	if spn == "" {
		spn = cifsSPNPrefix + host
	}

	initiator, releaseAuth, err := buildInitiator(ctx, opts, spn)
	if err != nil {
		return nil, err
	}
	// SMB2 derives its signing and encryption keys during DialContext and
	// never touches the initiator afterward, so release the Kerberos lease
	// and SPNEGO context as soon as Dial returns.
	defer releaseAuth()

	dialFn := opts.DialContext
	if dialFn == nil {
		netDialer := &net.Dialer{Timeout: defaultDialTimeout}
		dialFn = netDialer.DialContext
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := dialFn(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("smb: dial %s: %w", addr, err)
	}

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopCancel()

	dialer := &smb2.Dialer{
		Initiator: initiator,
		Negotiator: smb2.Negotiator{
			RequireMessageSigning: true,
			UseMessageEncryption:  opts.RequireEncryption,
		},
	}
	session, err := dialer.DialContext(ctx, conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("smb: session setup on %s: %w", host, err)
	}

	share, err := session.WithContext(ctx).Mount(shareName)
	if err != nil {
		_ = session.Logoff()
		_ = conn.Close()
		return nil, fmt.Errorf("smb: mount \\\\%s\\%s: %w", host, shareName, err)
	}

	return &Store{
		share:   share,
		session: session,
		conn:    conn,
		owned:   true,
	}, nil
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

// Close unmounts the share, logs off the SMB session, and closes the TCP
// connection. It is safe to call Close multiple times.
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
	s.mu.Unlock()

	if !owned {
		return nil
	}
	closeCtx, cancel := context.WithTimeout(context.Background(), defaultCloseTimeout)
	defer cancel()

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

func (s *Store) activeShare(ctx context.Context) (*smb2.Share, error) {
	if s == nil {
		return nil, errors.New("smb: store is nil")
	}
	if ctx == nil {
		return nil, errors.New("smb: context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("smb: context canceled: %w", err)
	}
	s.mu.Lock()
	share := s.share
	closed := s.closed
	s.mu.Unlock()
	if closed || share == nil {
		return nil, errors.New("smb: store is closed")
	}
	return share.WithContext(ctx), nil
}

// ReadDir lists the immediate entries in relPath on the mounted share.
func (s *Store) ReadDir(ctx context.Context, relPath string) ([]gpo.DirEntry, error) {
	share, err := s.activeShare(ctx)
	if err != nil {
		return nil, err
	}
	smbPath, err := normalizeSMBPath(relPath)
	if err != nil {
		return nil, err
	}
	infos, err := share.ReadDir(smbPath)
	if err != nil {
		return nil, fmt.Errorf("smb: readdir %q: %w", relPath, err)
	}
	entries := make([]gpo.DirEntry, 0, len(infos))
	for _, info := range infos {
		if info == nil {
			continue
		}
		name := info.Name()
		if name == "." || name == ".." {
			continue
		}
		entries = append(entries, gpo.DirEntry{
			Name:  name,
			IsDir: info.IsDir(),
		})
	}
	return entries, nil
}

// ReadDirLimit lists at most limit immediate entries on the mounted share.
//
//nolint:gocognit // Bounded paging handles filtered entries and partial EOF separately.
func (s *Store) ReadDirLimit(ctx context.Context, relPath string, limit int) ([]gpo.DirEntry, error) {
	if limit <= 0 {
		return nil, errors.New("smb: directory limit must be positive")
	}
	share, err := s.activeShare(ctx)
	if err != nil {
		return nil, err
	}
	smbPath, err := normalizeSMBPath(relPath)
	if err != nil {
		return nil, err
	}
	file, err := share.Open(smbPath)
	if err != nil {
		return nil, fmt.Errorf("smb: open directory %q: %w", relPath, err)
	}
	defer func() { _ = file.Close() }()
	entries := make([]gpo.DirEntry, 0, min(limit, 128))
	for len(entries) < limit {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("smb: read directory %q: %w", relPath, err)
		}
		infos, readErr := file.Readdir(min(limit-len(entries), 128))
		for _, info := range infos {
			if info == nil || info.Name() == "." || info.Name() == ".." {
				continue
			}
			entries = append(entries, gpo.DirEntry{Name: info.Name(), IsDir: info.IsDir()})
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("smb: readdir %q: %w", relPath, readErr)
		}
		if len(infos) == 0 {
			break
		}
	}
	slices.SortFunc(entries, func(a, b gpo.DirEntry) int { return strings.Compare(a.Name, b.Name) })
	return entries, nil
}

// ReadFile reads the contents of relPath on the mounted share (bounded to
// [gpo.MaxSYSVOLFileBytes]).
func (s *Store) ReadFile(ctx context.Context, relPath string) ([]byte, error) {
	share, err := s.activeShare(ctx)
	if err != nil {
		return nil, err
	}
	smbPath, err := normalizeSMBPath(relPath)
	if err != nil {
		return nil, err
	}
	file, err := share.Open(smbPath)
	if err != nil {
		return nil, fmt.Errorf("smb: open %q: %w", relPath, err)
	}
	defer func() { _ = file.Close() }()

	var buf bytes.Buffer
	if info, statErr := file.Stat(); statErr == nil {
		if info.Size() > gpo.MaxSYSVOLFileBytes {
			return nil, fmt.Errorf("smb: file %q exceeds %d-byte limit", relPath, gpo.MaxSYSVOLFileBytes)
		}
		if info.Size() > 0 {
			buf.Grow(int(min(info.Size()+1, maxReadPrealloc)))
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
// parent directories. Writes are bounded to [gpo.MaxSYSVOLFileBytes].
func (s *Store) WriteFile(ctx context.Context, relPath string, data []byte) error {
	if len(data) > gpo.MaxSYSVOLFileBytes {
		return fmt.Errorf("smb: write %q exceeds %d-byte limit", relPath, gpo.MaxSYSVOLFileBytes)
	}
	share, err := s.activeShare(ctx)
	if err != nil {
		return err
	}
	smbPath, err := normalizeSMBPath(relPath)
	if err != nil {
		return err
	}
	if idx := strings.LastIndexByte(smbPath, '\\'); idx > 0 {
		dir := smbPath[:idx]
		if err := share.MkdirAll(dir, defaultDirPerm); err != nil {
			return fmt.Errorf("smb: mkdir %q: %w", dir, err)
		}
	}
	if err := share.WriteFile(smbPath, data, defaultFilePerm); err != nil {
		return fmt.Errorf("smb: write %q: %w", relPath, err)
	}
	return nil
}

// Remove deletes the file at relPath on the mounted share.
func (s *Store) Remove(ctx context.Context, relPath string) error {
	share, err := s.activeShare(ctx)
	if err != nil {
		return err
	}
	smbPath, err := normalizeSMBPath(relPath)
	if err != nil {
		return err
	}
	if err := share.Remove(smbPath); err != nil {
		return fmt.Errorf("smb: remove %q: %w", relPath, err)
	}
	return nil
}

func normalizeSMBPath(relPath string) (string, error) {
	cleaned := strings.TrimSpace(relPath)
	if strings.ContainsFunc(cleaned, unicode.IsControl) {
		return "", fmt.Errorf("smb: path %q contains control character", relPath)
	}
	if strings.ContainsRune(cleaned, '\\') {
		cleaned = strings.ReplaceAll(cleaned, "\\", "/")
	}
	cleaned = strings.TrimLeft(cleaned, "/")
	if cleaned == "" || cleaned == "." {
		return "", errors.New("smb: path is empty")
	}
	if strings.ContainsRune(cleaned, ':') {
		return "", fmt.Errorf("smb: path %q must be relative without drive/stream specifier", relPath)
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
