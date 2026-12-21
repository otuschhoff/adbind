//go:build !windows

package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/queryaccess"
)

// QueryAdapter owns framing and request deadlines, not listeners or admission.
// ConnectionBytes includes its bounded decode/request/response working set.
type QueryAdapter struct {
	ConnectionBytes int64
	Serve           func(context.Context, net.Conn) error
}

// QueryEndpoint describes the ownership, admission, access, and adapter policy for one query socket.
type QueryEndpoint struct {
	Name, Kind, Profile, Path string
	Service                   string
	Mode                      os.FileMode
	UID, GID                  *int
	ActivationName            string
	Legacy                    bool
	Enumeration               bool
	Netgroups                 bool
	Services, Hosts, Networks bool
	Automount                 bool
	SSHUsers, SSHHosts        bool
	Sudo                      bool
	SubIDs                    bool
	Certificates              bool
	WINS                      bool
	Capabilities              []string
	Limits                    netutil.Limits
	Adapter                   QueryAdapter
	Access                    queryaccess.Policy
}

// QueryEndpointStatus is a public snapshot of a prepared query endpoint.
type QueryEndpointStatus struct {
	Name          string                    `json:"name"`
	Kind          string                    `json:"kind"`
	Profile       string                    `json:"profile"`
	Service       string                    `json:"service,omitempty"`
	Enumeration   bool                      `json:"enumeration"`
	Netgroups     bool                      `json:"netgroups"`
	Services      bool                      `json:"services"`
	Hosts         bool                      `json:"hosts"`
	Networks      bool                      `json:"networks"`
	Automount     bool                      `json:"automount"`
	SSHUsers      bool                      `json:"ssh_users,omitempty"`
	SSHHosts      bool                      `json:"ssh_hosts,omitempty"`
	Sudo          bool                      `json:"sudo,omitempty"`
	SubIDs        bool                      `json:"subids,omitempty"`
	Certificates  bool                      `json:"certificates,omitempty"`
	WINS          bool                      `json:"wins,omitempty"`
	Capabilities  []string                  `json:"capabilities,omitempty"`
	Bound         bool                      `json:"bound"`
	Activated     bool                      `json:"activated"`
	PeerFailures  uint64                    `json:"peer_failures"`
	AccessDenials uint64                    `json:"access_denials"`
	ServeErrors   uint64                    `json:"serve_errors"`
	Admission     netutil.AdmissionSnapshot `json:"admission"`
}

type queryListener struct {
	endpoint      QueryEndpoint
	listener      net.Listener
	owned         os.FileInfo
	work          *netutil.Work
	bound         atomic.Bool
	peerFailures  atomic.Uint64
	accessDenials atomic.Uint64
	serveErrors   atomic.Uint64
}

// QueryEndpoints owns prepared query listeners and their aggregate admission lifecycle.
type QueryEndpoints struct {
	logger *logging.Logger

	listeners []*queryListener
	work      *netutil.Work
	mu        sync.Mutex
	started   bool
	stopped   bool
	accepts   sync.WaitGroup
	stopOnce  sync.Once
	stopErr   error
}

const (
	maxQueryListeners          = 17 // Sixteen explicit endpoints plus the legacy listener.
	querySocketAllowedModeMask = os.FileMode(0o666)
	querySocketOwnerRWMode     = os.FileMode(0o600)
	legacySocketDirMode        = os.FileMode(0o755)
)

// PrepareQueryEndpoints takes ownership of every activated listener, including
// on failure. No accept loop starts until the entire set is prepared.
func PrepareQueryEndpoints(appLogger *logging.Logger, endpoints []QueryEndpoint, limits netutil.Limits, activated map[string]net.Listener) (*QueryEndpoints, error) {
	return PrepareQueryEndpointsWithAdmission(appLogger, endpoints, limits, activated, nil)
}

// PrepareQueryEndpointsWithAdmission shares the aggregate budget with other
// query transports owned by the same runtime.
func PrepareQueryEndpointsWithAdmission(appLogger *logging.Logger, endpoints []QueryEndpoint, limits netutil.Limits, activated map[string]net.Listener, work *netutil.Work) (_ *QueryEndpoints, err error) {
	if work == nil {
		work = netutil.NewWork(limits)
	}
	set := &QueryEndpoints{logger: appLogger, work: work}
	for _, listener := range activated {
		if unix, ok := listener.(*net.UnixListener); ok && unix != nil {
			unix.SetUnlinkOnClose(false)
		}
	}
	defer func() {
		err = closeUnusedActivation(activated, err)
		if err != nil {
			err = errors.Join(err, set.Stop())
		}
	}()
	if err := set.planListeners(endpoints, limits, activated); err != nil {
		return nil, err
	}
	if err := set.preflightPaths(); err != nil {
		return nil, err
	}
	for _, item := range set.listeners {
		if err := item.prepare(activated); err != nil {
			return nil, err
		}
		item.bound.Store(true)
	}
	return set, nil
}

func closeUnusedActivation(activated map[string]net.Listener, err error) error {
	for _, listener := range activated {
		if listener == nil {
			continue
		}
		if unix, ok := listener.(*net.UnixListener); ok && unix == nil {
			continue
		}
		err = errors.Join(err, listener.Close())
	}
	return err
}

func (set *QueryEndpoints) planListeners(endpoints []QueryEndpoint, limits netutil.Limits, activated map[string]net.Listener) error {
	if set.work.Limits != limits.WithDefaults() {
		return errors.New("shared query admission limits differ from aggregate limits")
	}
	if len(endpoints) > maxQueryListeners {
		return fmt.Errorf("query listener set exceeds %d endpoints", maxQueryListeners)
	}
	names := make(map[string]bool, len(endpoints))
	paths := make(map[string]bool, len(endpoints))
	activationNames := make(map[string]bool, len(activated))
	set.listeners = make([]*queryListener, 0, len(endpoints))
	for _, endpoint := range endpoints {
		if err := set.planListener(endpoint, limits, activated, names, paths, activationNames); err != nil {
			return err
		}
	}
	for name := range activated {
		if !activationNames[name] {
			return fmt.Errorf("unmatched activation descriptor %q", name)
		}
	}
	return nil
}

func (set *QueryEndpoints) planListener(
	endpoint QueryEndpoint,
	limits netutil.Limits,
	activated map[string]net.Listener,
	names, paths, activationNames map[string]bool,
) error {
	access, err := endpoint.Access.ForEndpoint(endpoint.Kind)
	if err != nil {
		return fmt.Errorf("query endpoint %s access: %w", endpoint.Name, err)
	}
	endpoint.Access = access
	if endpoint.Name == "" || names[endpoint.Name] || paths[endpoint.Path] {
		return errors.New("query endpoint name/path collision")
	}
	names[endpoint.Name], paths[endpoint.Path] = true, true
	if validateUnixSocketPathErr := netutil.ValidateUnixSocketPath(endpoint.Path); validateUnixSocketPathErr != nil {
		return fmt.Errorf("query endpoint %s: %w", endpoint.Name, validateUnixSocketPathErr)
	}
	if endpoint.Mode&^querySocketAllowedModeMask != 0 || endpoint.Mode&querySocketOwnerRWMode != querySocketOwnerRWMode {
		return fmt.Errorf("query endpoint %s requires a read/write socket mode", endpoint.Name)
	}
	effective, err := netutil.ChildLimits(limits, endpoint.Limits)
	if err != nil {
		return fmt.Errorf("resolve query endpoint %s limits: %w", endpoint.Name, err)
	}
	if endpoint.Adapter.Serve == nil || endpoint.Adapter.ConnectionBytes <= 0 ||
		endpoint.Adapter.ConnectionBytes > effective.MaxBytes {
		return fmt.Errorf("query endpoint %s has no adapter or insufficient working-set budget", endpoint.Name)
	}
	endpoint.Limits = effective
	endpoint.Capabilities = append([]string(nil), endpoint.Capabilities...)
	if endpoint.ActivationName != "" {
		if activationNames[endpoint.ActivationName] || activated[endpoint.ActivationName] == nil {
			return fmt.Errorf("query endpoint %s has duplicate or missing activation descriptor", endpoint.Name)
		}
		activationNames[endpoint.ActivationName] = true
	}
	set.listeners = append(set.listeners, &queryListener{endpoint: endpoint, work: netutil.NewWork(effective)})
	return nil
}

func (set *QueryEndpoints) preflightPaths() error {
	// Preflight every path before creating any socket. Existing paths, including
	// stale sockets and hard-linked aliases, are never taken over.
	var existing []os.FileInfo
	for _, item := range set.listeners {
		endpoint := item.endpoint
		if err := netutil.ValidateOwnedParents(endpoint.Path); err != nil {
			return fmt.Errorf("validate query endpoint %s directory ownership: %w", endpoint.Name, err)
		}
		info, statErr := os.Lstat(endpoint.Path)
		if statErr == nil && info != nil {
			for _, previous := range existing {
				if os.SameFile(previous, info) {
					return fmt.Errorf("query endpoint %s aliases another socket inode", endpoint.Name)
				}
			}
			existing = append(existing, info)
		}
		if err := endpoint.validatePreflightPath(info, statErr); err != nil {
			return err
		}
	}
	return nil
}

func (endpoint QueryEndpoint) validatePreflightPath(info os.FileInfo, statErr error) error {
	if endpoint.ActivationName != "" {
		if statErr != nil || info == nil || info.Mode()&os.ModeSocket == 0 {
			return errors.Join(fmt.Errorf("query endpoint %s activation path is not a socket", endpoint.Name), statErr)
		}
		return nil
	}
	if !errors.Is(statErr, os.ErrNotExist) {
		return errors.Join(fmt.Errorf("query endpoint %s path already exists; refusing ownership", endpoint.Name), statErr)
	}
	if endpoint.Legacy {
		return nil
	}
	parent, err := os.Stat(filepath.Dir(endpoint.Path))
	if err != nil || parent == nil || !parent.IsDir() {
		return errors.Join(fmt.Errorf("query endpoint %s requires an operator-provisioned parent", endpoint.Name), err)
	}
	return nil
}

func (item *queryListener) prepare(activated map[string]net.Listener) error {
	endpoint := item.endpoint
	if endpoint.ActivationName != "" {
		return item.adopt(activated)
	}
	if endpoint.Legacy {
		// Clients outside the owner/group need to traverse the parent to reach
		// the legacy socket. Mode 0755 permits listing and traversal, not writes
		// by those clients. Preflight validates the parent chain; recheck it here.
		if err := os.MkdirAll(filepath.Dir(endpoint.Path), legacySocketDirMode); err != nil { // #nosec G301 -- preserve legacy socket access
			return fmt.Errorf("create legacy query endpoint directory: %w", err)
		}
		if err := netutil.ValidateOwnedParents(endpoint.Path); err != nil {
			return fmt.Errorf("recheck legacy query endpoint directory ownership: %w", err)
		}
	}
	var err error
	item.listener, item.owned, err = bindQuerySocket(endpoint)
	if err != nil {
		return fmt.Errorf("bind query endpoint %s: %w", endpoint.Name, err)
	}
	return nil
}

func (item *queryListener) adopt(activated map[string]net.Listener) error {
	endpoint := item.endpoint
	unix, ok := activated[endpoint.ActivationName].(*net.UnixListener)
	if !ok || unix == nil {
		return fmt.Errorf("query endpoint %s descriptor type/address mismatch", endpoint.Name)
	}
	addr := unix.Addr()
	if addr == nil || addr.Network() != "unix" || addr.String() != endpoint.Path {
		return fmt.Errorf("query endpoint %s descriptor type/address mismatch", endpoint.Name)
	}
	if err := validateQuerySocket(endpoint); err != nil {
		return err
	}
	unix.SetUnlinkOnClose(false)
	item.listener = unix
	delete(activated, endpoint.ActivationName)
	return nil
}

func validateQuerySocket(endpoint QueryEndpoint) error {
	info, err := os.Lstat(endpoint.Path)
	if err != nil {
		return fmt.Errorf("inspect query endpoint %s socket: %w", endpoint.Name, err)
	}
	if info.Mode()&os.ModeSocket == 0 || !endpoint.Legacy && info.Mode().Perm() != endpoint.Mode {
		return fmt.Errorf("query endpoint %s socket type/mode mismatch", endpoint.Name)
	}
	return validateQuerySocketOwner(info, endpoint.UID, endpoint.GID)
}

// Admission returns the aggregate admission counters shared by the endpoint set.
func (set *QueryEndpoints) Admission() netutil.AdmissionSnapshot {
	if set == nil || set.work == nil {
		return netutil.AdmissionSnapshot{}
	}
	return set.work.Admission()
}

// Snapshot returns current listener state and per-endpoint failure counters.
func (set *QueryEndpoints) Snapshot() []QueryEndpointStatus {
	if set == nil {
		return []QueryEndpointStatus{}
	}
	result := make([]QueryEndpointStatus, 0, len(set.listeners))
	for _, item := range set.listeners {
		result = append(result, QueryEndpointStatus{
			Name: item.endpoint.Name, Kind: item.endpoint.Kind,
			Profile: item.endpoint.Profile, Service: item.endpoint.Service, Enumeration: item.endpoint.Enumeration, Netgroups: item.endpoint.Netgroups,
			Services: item.endpoint.Services, Hosts: item.endpoint.Hosts, Networks: item.endpoint.Networks, Automount: item.endpoint.Automount,
			SSHUsers: item.endpoint.SSHUsers, SSHHosts: item.endpoint.SSHHosts,
			Sudo:         item.endpoint.Sudo,
			SubIDs:       item.endpoint.SubIDs,
			Certificates: item.endpoint.Certificates,
			WINS:         item.endpoint.WINS,
			Capabilities: append([]string(nil), item.endpoint.Capabilities...),
			Bound:        item.bound.Load(), Activated: item.endpoint.ActivationName != "",
			PeerFailures: item.peerFailures.Load(), AccessDenials: item.accessDenials.Load(),
			ServeErrors: item.serveErrors.Load(), Admission: item.work.Admission(),
		})
	}
	return result
}

// Run accepts and serves requests until context cancellation, admission shutdown, or a listener failure.
func (set *QueryEndpoints) Run(ctx context.Context) error {
	if set == nil {
		return errors.New("query endpoints are nil")
	}
	if ctx == nil {
		return errors.New("query endpoints require a lifecycle context")
	}
	set.mu.Lock()
	if set.stopped {
		set.mu.Unlock()
		return nil
	}
	if set.started {
		set.mu.Unlock()
		return errors.New("query endpoints cannot be restarted")
	}
	set.started = true
	failures := make(chan error, len(set.listeners))
	for _, item := range set.listeners {
		set.accepts.Go(func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					failures <- fmt.Errorf("panic in query endpoint %s accept loop: %v", item.endpoint.Name, recovered)
				}
			}()
			if err := set.accept(item); err != nil {
				failures <- err
			}
		})
	}
	set.mu.Unlock()
	var err error
	select {
	case <-ctx.Done():
	case <-set.work.Context.Done():
	case err = <-failures:
	}
	stopErr := set.Stop()
	close(failures)
	for failure := range failures {
		err = errors.Join(err, failure)
	}
	return errors.Join(err, stopErr)
}

func (set *QueryEndpoints) accept(item *queryListener) error {
	for {
		conn, err := acceptWithRetry(set.work.Context, set.logger, item.listener)
		if err != nil {
			if set.work.Context.Err() != nil && (isListenerClosedErr(err) || errors.Is(err, set.work.Context.Err())) {
				return nil
			}
			return fmt.Errorf("accept query endpoint %s: %w", item.endpoint.Name, err)
		}
		set.admitConnection(item, conn)
	}
}

func (set *QueryEndpoints) admitConnection(item *queryListener, conn net.Conn) {
	if !set.work.Add(conn) {
		closeSocketConnection(set.logger, conn)
		return
	}
	if !item.work.Add(conn) {
		set.work.Remove(conn)
		return
	}
	bytes := item.endpoint.Adapter.ConnectionBytes
	if !set.work.Acquire(bytes) {
		item.work.Remove(conn)
		set.work.Remove(conn)
		return
	}
	if !item.work.Acquire(bytes) {
		set.work.Release(bytes)
		item.work.Remove(conn)
		set.work.Remove(conn)
		return
	}
	go set.serve(item, conn, bytes)
}

func (set *QueryEndpoints) serve(item *queryListener, conn net.Conn, bytes int64) {
	defer set.work.Remove(conn)
	defer item.work.Remove(conn)
	defer set.work.Release(bytes)
	defer item.work.Release(bytes)
	defer func() {
		if recover() != nil {
			item.serveErrors.Add(1)
			set.logger.Errorf("Query endpoint %s: recovered panic in connection handler", item.endpoint.Name)
		}
	}()
	peer, err := queryPeer(conn)
	if err != nil {
		item.peerFailures.Add(1)
		set.logger.Infof("Query endpoint %s: kernel peer metadata unavailable: %v", item.endpoint.Name, err)
		return
	}
	ctx := context.WithValue(set.work.Context, queryPeerKey{}, peer)
	if err := AuthorizeQueryPeer(ctx, item.endpoint.Access); err != nil {
		item.accessDenials.Add(1)
		set.logger.Infof("Query endpoint %s: caller access denied", item.endpoint.Name)
		return
	}
	if err := item.endpoint.Adapter.Serve(ctx, conn); err != nil {
		item.serveErrors.Add(1)
		set.logger.Infof("Query endpoint %s: adapter failed", item.endpoint.Name)
	}
}

// Stop closes listeners, drains admitted work, and removes sockets owned by this set.
func (set *QueryEndpoints) Stop() error {
	if set == nil {
		return nil
	}
	set.stopOnce.Do(func() {
		set.mu.Lock()
		set.stopped = true
		set.work.Stop()
		for _, item := range set.listeners {
			item.work.Stop()
			item.bound.Store(false)
			if item.listener != nil {
				if err := item.listener.Close(); !errors.Is(err, net.ErrClosed) {
					set.stopErr = errors.Join(set.stopErr, err)
				}
			}
		}
		set.mu.Unlock()
		set.accepts.Wait()
		set.stopErr = errors.Join(set.stopErr, set.work.Wait())
		for _, item := range set.listeners {
			if err := item.removeOwnedSocket(); err != nil {
				set.stopErr = errors.Join(set.stopErr, err)
			}
		}
	})
	return set.stopErr
}

func (item *queryListener) removeOwnedSocket() error {
	if item.owned == nil {
		return nil
	}
	path := item.endpoint.Path
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect owned query socket %s: %w", path, err)
	}
	if !os.SameFile(info, item.owned) {
		return fmt.Errorf("query endpoint %s inode replaced; leaving replacement untouched", item.endpoint.Name)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove owned query socket %s: %w", path, err)
	}
	return nil
}
