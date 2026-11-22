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
	listeners []*queryListener
	work      *netutil.Work
	mu        sync.Mutex
	started   bool
	stopped   bool
	accepts   sync.WaitGroup
	stopOnce  sync.Once
	stopErr   error
}

const maxQueryListeners = 17 // Sixteen explicit endpoints plus the legacy listener.

// PrepareQueryEndpoints takes ownership of every activated listener, including
// on failure. No accept loop starts until the entire set is prepared.
func PrepareQueryEndpoints(endpoints []QueryEndpoint, limits netutil.Limits, activated map[string]net.Listener) (_ *QueryEndpoints, err error) {
	return PrepareQueryEndpointsWithAdmission(endpoints, limits, activated, nil)
}

// PrepareQueryEndpointsWithAdmission shares the aggregate budget with other
// query transports owned by the same runtime.
func PrepareQueryEndpointsWithAdmission(endpoints []QueryEndpoint, limits netutil.Limits, activated map[string]net.Listener, work *netutil.Work) (_ *QueryEndpoints, err error) {
	if work == nil {
		work = netutil.NewWork(limits)
	}
	set := &QueryEndpoints{work: work}
	for _, listener := range activated {
		if unix, ok := listener.(*net.UnixListener); ok && unix != nil {
			unix.SetUnlinkOnClose(false)
		}
	}
	defer func() {
		for _, listener := range activated {
			if listener != nil {
				err = errors.Join(err, listener.Close())
			}
		}
		if err != nil {
			err = errors.Join(err, set.Stop())
		}
	}()
	if work.Limits != limits.WithDefaults() {
		return nil, errors.New("shared query admission limits differ from aggregate limits")
	}
	if len(endpoints) > maxQueryListeners {
		return nil, fmt.Errorf("query listener set exceeds %d endpoints", maxQueryListeners)
	}
	names, paths, activationNames := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, endpoint := range endpoints {
		access, err := endpoint.Access.ForEndpoint(endpoint.Kind)
		if err != nil {
			return nil, fmt.Errorf("query endpoint %s access: %w", endpoint.Name, err)
		}
		endpoint.Access = access
		if endpoint.Name == "" || names[endpoint.Name] || paths[endpoint.Path] {
			return nil, errors.New("query endpoint name/path collision")
		}
		names[endpoint.Name], paths[endpoint.Path] = true, true
		if validateUnixSocketPathErr := netutil.ValidateUnixSocketPath(endpoint.Path); validateUnixSocketPathErr != nil {
			return nil, fmt.Errorf("query endpoint %s: %w", endpoint.Name, validateUnixSocketPathErr)
		}
		if endpoint.Mode&^0o666 != 0 || endpoint.Mode&0o600 != 0o600 {
			return nil, fmt.Errorf("query endpoint %s requires a read/write socket mode", endpoint.Name)
		}
		effective, err := netutil.ChildLimits(limits, endpoint.Limits)
		if err != nil {
			return nil, fmt.Errorf("resolve query endpoint %s limits: %w", endpoint.Name, err)
		}
		if endpoint.Adapter.Serve == nil || endpoint.Adapter.ConnectionBytes <= 0 ||
			endpoint.Adapter.ConnectionBytes > effective.MaxBytes {
			return nil, fmt.Errorf("query endpoint %s has no adapter or insufficient working-set budget", endpoint.Name)
		}
		endpoint.Limits = effective
		endpoint.Capabilities = append([]string(nil), endpoint.Capabilities...)
		if endpoint.ActivationName != "" {
			if activationNames[endpoint.ActivationName] || activated[endpoint.ActivationName] == nil {
				return nil, fmt.Errorf("query endpoint %s has duplicate or missing activation descriptor", endpoint.Name)
			}
			activationNames[endpoint.ActivationName] = true
		}
		set.listeners = append(set.listeners, &queryListener{endpoint: endpoint, work: netutil.NewWork(effective)})
	}
	for name := range activated {
		if !activationNames[name] {
			return nil, fmt.Errorf("unmatched activation descriptor %q", name)
		}
	}
	// Preflight every path before creating any socket. Existing paths, including
	// stale sockets and hard-linked aliases, are never taken over.
	var existing []os.FileInfo
	for _, item := range set.listeners {
		endpoint := item.endpoint
		if err := netutil.ValidateOwnedParents(endpoint.Path); err != nil {
			return nil, fmt.Errorf("validate query endpoint %s directory ownership: %w", endpoint.Name, err)
		}
		info, statErr := os.Lstat(endpoint.Path)
		if statErr == nil {
			for _, previous := range existing {
				if os.SameFile(previous, info) {
					return nil, fmt.Errorf("query endpoint %s aliases another socket inode", endpoint.Name)
				}
			}
			existing = append(existing, info)
		}
		if endpoint.ActivationName == "" {
			if !errors.Is(statErr, os.ErrNotExist) {
				return nil, errors.Join(fmt.Errorf("query endpoint %s path already exists; refusing ownership", endpoint.Name), statErr)
			}
			if !endpoint.Legacy {
				parent, err := os.Stat(filepath.Dir(endpoint.Path))
				if err != nil || !parent.IsDir() {
					return nil, errors.Join(fmt.Errorf("query endpoint %s requires an operator-provisioned parent", endpoint.Name), err)
				}
			}
		} else if statErr != nil || info.Mode()&os.ModeSocket == 0 {
			return nil, errors.Join(fmt.Errorf("query endpoint %s activation path is not a socket", endpoint.Name), statErr)
		}
	}
	for _, item := range set.listeners {
		endpoint := item.endpoint
		if endpoint.ActivationName != "" {
			listener := activated[endpoint.ActivationName]
			unix, ok := listener.(*net.UnixListener)
			if !ok || unix == nil || listener.Addr().Network() != "unix" || listener.Addr().String() != endpoint.Path {
				return nil, fmt.Errorf("query endpoint %s descriptor type/address mismatch", endpoint.Name)
			}
			if err := validateQuerySocket(endpoint); err != nil {
				return nil, err
			}
			unix.SetUnlinkOnClose(false)
			item.listener = listener
			delete(activated, endpoint.ActivationName)
		} else {
			if endpoint.Legacy {
				if err := os.MkdirAll(filepath.Dir(endpoint.Path), 0o755); err != nil {
					return nil, fmt.Errorf("create legacy query endpoint directory: %w", err)
				}
				if err := netutil.ValidateOwnedParents(endpoint.Path); err != nil {
					return nil, fmt.Errorf("recheck legacy query endpoint directory ownership: %w", err)
				}
			}
			var bindErr error
			item.listener, item.owned, bindErr = bindQuerySocket(endpoint)
			if bindErr != nil {
				return nil, fmt.Errorf("bind query endpoint %s: %w", endpoint.Name, bindErr)
			}
		}
		item.bound.Store(true)
	}
	return set, nil
}

func validateQuerySocket(endpoint QueryEndpoint) error {
	info, err := os.Lstat(endpoint.Path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 || !endpoint.Legacy && info.Mode().Perm() != endpoint.Mode {
		return fmt.Errorf("query endpoint %s socket type/mode mismatch", endpoint.Name)
	}
	return validateQuerySocketOwner(info, endpoint.UID, endpoint.GID)
}

// Admission returns the aggregate admission counters shared by the endpoint set.
func (set *QueryEndpoints) Admission() netutil.AdmissionSnapshot { return set.work.Admission() }

// Snapshot returns current listener state and per-endpoint failure counters.
func (set *QueryEndpoints) Snapshot() []QueryEndpointStatus {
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
		set.accepts.Add(1)
		go func() {
			defer set.accepts.Done()
			if err := set.accept(item); err != nil {
				failures <- err
			}
		}()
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
		conn, err := acceptWithRetry(set.work.Context, item.listener)
		if err != nil {
			if set.work.Context.Err() != nil && (isListenerClosedErr(err) || errors.Is(err, set.work.Context.Err())) {
				return nil
			}
			return fmt.Errorf("accept query endpoint %s: %w", item.endpoint.Name, err)
		}
		if !set.work.Add(conn) {
			conn.Close()
			continue
		}
		if !item.work.Add(conn) {
			set.work.Remove(conn)
			continue
		}
		bytes := item.endpoint.Adapter.ConnectionBytes
		if !set.work.Acquire(bytes) {
			item.work.Remove(conn)
			set.work.Remove(conn)
			continue
		}
		if !item.work.Acquire(bytes) {
			set.work.Release(bytes)
			item.work.Remove(conn)
			set.work.Remove(conn)
			continue
		}
		go func() {
			defer set.work.Remove(conn)
			defer item.work.Remove(conn)
			defer set.work.Release(bytes)
			defer item.work.Release(bytes)
			peer, err := queryPeer(conn)
			if err != nil {
				item.peerFailures.Add(1)
				logging.Infof("Query endpoint %s: kernel peer metadata unavailable: %v", item.endpoint.Name, err)
				return
			}
			ctx := context.WithValue(set.work.Context, queryPeerKey{}, peer)
			if err := AuthorizeQueryPeer(ctx, item.endpoint.Access); err != nil {
				item.accessDenials.Add(1)
				logging.Infof("Query endpoint %s: caller access denied", item.endpoint.Name)
				return
			}
			if err := item.endpoint.Adapter.Serve(ctx, conn); err != nil {
				item.serveErrors.Add(1)
				logging.Infof("Query endpoint %s: adapter failed", item.endpoint.Name)
			}
		}()
	}
}

// Stop closes listeners, drains admitted work, and removes sockets owned by this set.
func (set *QueryEndpoints) Stop() error {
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
			if item.owned == nil {
				continue
			}
			info, err := os.Lstat(item.endpoint.Path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err == nil && !os.SameFile(info, item.owned) {
				err = fmt.Errorf("query endpoint %s inode replaced; leaving replacement untouched", item.endpoint.Name)
			}
			if err == nil {
				err = os.Remove(item.endpoint.Path)
			}
			set.stopErr = errors.Join(set.stopErr, err)
		}
	})
	return set.stopErr
}
