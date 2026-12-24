//go:build linux

package server

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func queryFixture(t *testing.T, count int, serve func(context.Context, net.Conn) error) []QueryEndpoint {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer closeSocketFixture(t, root)
	if err := root.Chmod(".", 0o700); err != nil {
		t.Fatal(err)
	}
	result := make([]QueryEndpoint, count)
	for index := range result {
		name := string(rune('a' + index))
		result[index] = QueryEndpoint{
			Name: name, Kind: "sssd-nss", Profile: "fixture-only",
			Path: filepath.Join(root.Name(), name), Mode: 0o600, Adapter: QueryAdapter{ConnectionBytes: 128, Serve: serve},
		}
	}
	return result
}

func waitQuery(t *testing.T, condition func() bool) {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !condition() {
		select {
		case <-timer.C:
			t.Fatal("query lifecycle condition did not become true")
		case <-tick.C:
		}
	}
}

func runQueryFixture(t *testing.T, endpoints []QueryEndpoint, limits netutil.Limits) *QueryEndpoints {
	t.Helper()
	set, err := PrepareQueryEndpoints(nil, endpoints, limits, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- set.Run(t.Context()) }()
	t.Cleanup(func() {
		if err := set.Stop(); err != nil {
			t.Error(err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("query accept loops did not join")
		}
	})
	return set
}

func queryDial(t *testing.T, path string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeSocketFixture(t, conn) })
	return conn
}

func TestQueryEndpointsMultipleSocketsAndKernelPeer(t *testing.T) {
	peers := make(chan QueryPeer, 2)
	endpoints := queryFixture(t, 2, func(ctx context.Context, conn net.Conn) error {
		body := make([]byte, len("claimed-root"))
		if _, err := io.ReadFull(conn, body); err != nil {
			return err
		}
		peer, ok := QueryPeerFromContext(ctx)
		if !ok {
			return errors.New("missing kernel peer")
		}
		peers <- peer
		_, err := conn.Write(body)
		return err
	})
	set := runQueryFixture(t, endpoints, netutil.Limits{})
	for _, endpoint := range endpoints {
		conn := queryDial(t, endpoint.Path)
		if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, "claimed-root"); err != nil {
			t.Fatal(err)
		}
		body := make([]byte, len("claimed-root"))
		if _, err := io.ReadFull(conn, body); err != nil || string(body) != "claimed-root" {
			t.Fatal("wrong fixture frame", string(body), err)
		}
		peer := <-peers
		if !isCurrentQueryPeer(peer) {
			t.Fatal("claimed identity replaced kernel credentials", peer)
		}

		info, err := os.Lstat(endpoint.Path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatal("socket permissions not applied", info, err)
		}
	}
	waitQuery(t, func() bool { return set.Admission().Connections == 0 })
	for _, status := range set.Snapshot() {
		if !status.Bound || status.Activated || status.PeerFailures != 0 || status.ServeErrors != 0 {
			t.Fatal("incorrect endpoint diagnostics", status)
		}
	}
}

func isCurrentQueryPeer(peer QueryPeer) bool {
	return int64(peer.PID) == int64(os.Getpid()) &&
		int64(peer.UID) == int64(os.Geteuid()) &&
		int64(peer.GID) == int64(os.Getegid())
}

func TestQueryEndpointPreflightRefusesUnsafePaths(t *testing.T) {
	for _, name := range []string{"duplicate-path", "duplicate-name", "symlink", "symlink-parent", "foreign-active", "stale", "regular", "missing-parent", "writable-parent", "no-adapter", "small-budget"} {
		t.Run(name, func(t *testing.T) {
			endpoints := queryFixture(t, 2, func(context.Context, net.Conn) error { return nil })
			var foreign *net.UnixListener
			switch name {
			case "duplicate-path":
				endpoints[1].Path = endpoints[0].Path
			case "duplicate-name":
				endpoints[1].Name = endpoints[0].Name
			case "symlink":
				if err := os.Symlink("missing", endpoints[1].Path); err != nil {
					t.Fatal(err)
				}
			case "symlink-parent":
				link := filepath.Join(filepath.Dir(endpoints[0].Path), "linked")
				if err := os.Symlink(t.TempDir(), link); err != nil {
					t.Fatal(err)
				}
				endpoints[1].Path = filepath.Join(link, "query")
			case "foreign-active", "stale":
				var err error
				foreign, err = net.ListenUnix("unix", &net.UnixAddr{Name: endpoints[1].Path, Net: "unix"})
				if err != nil {
					t.Fatal(err)
				}
				foreign.SetUnlinkOnClose(false)
				t.Cleanup(func() { closeSocketFixture(t, foreign) })
				if name == "stale" {
					if closeErr := foreign.Close(); closeErr != nil {
						t.Fatal(closeErr)
					}
				}
			case "regular":
				if err := os.WriteFile(endpoints[1].Path, []byte("foreign"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "missing-parent":
				endpoints[1].Path = filepath.Join(filepath.Dir(endpoints[1].Path), "absent", "query")
			case "writable-parent":
				root, err := os.OpenRoot(filepath.Dir(endpoints[1].Path))
				if err != nil {
					t.Fatal(err)
				}
				defer closeSocketFixture(t, root)
				if err := root.Mkdir("writable", 0o700); err != nil {
					t.Fatal(err)
				}
				if err := root.Chmod("writable", 0o777); err != nil {
					t.Fatal(err)
				}
				endpoints[1].Path = filepath.Join(root.Name(), "writable", "query")
			case "no-adapter":
				endpoints[1].Adapter = QueryAdapter{}
			case "small-budget":
				endpoints[1].Limits.MaxBytes = 127
			}
			before, err := os.Lstat(endpoints[1].Path)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal("inspect fixture endpoint before preflight:", err)
			}
			if set, err := PrepareQueryEndpoints(nil, endpoints, netutil.Limits{}, nil); err == nil {
				if stopErr := set.Stop(); stopErr != nil {
					t.Error(stopErr)
				}
				t.Fatal("unsafe endpoint plan was accepted")
			}
			if _, err := os.Lstat(endpoints[0].Path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("preflight created a partial socket", err)
			}
			if before != nil {
				after, err := os.Lstat(endpoints[1].Path)
				if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
					t.Fatal("foreign path changed", err)
				}
			}
			if name == "foreign-active" {
				conn := queryDial(t, endpoints[1].Path)
				if closeErr := conn.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
			}
		})
	}
}

func TestQueryEndpointPermissionFailureRollsBackOwnedSocket(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory write permission; run unprivileged")
	}
	endpoints := queryFixture(t, 2, func(context.Context, net.Conn) error { return nil })
	root, err := os.OpenRoot(filepath.Dir(endpoints[1].Path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeSocketFixture(t, root) })
	const directory = "readonly"
	if mkdirErr := root.Mkdir(directory, 0o500); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	t.Cleanup(func() {
		if chmodErr := root.Chmod(directory, 0o700); chmodErr != nil {
			t.Error(chmodErr)
		}
	})
	parent := filepath.Join(root.Name(), directory)
	endpoints[1].Path = filepath.Join(parent, "query")
	before, err := os.Stat(parent)
	if err != nil {
		t.Fatal(err)
	}
	if set, prepareQueryEndpointsErr := PrepareQueryEndpoints(nil, endpoints, netutil.Limits{}, nil); prepareQueryEndpointsErr == nil || !errors.Is(prepareQueryEndpointsErr, os.ErrPermission) {
		if set != nil {
			if stopErr := set.Stop(); stopErr != nil {
				t.Error(stopErr)
			}
		}
		t.Fatal("permission failure was hidden", prepareQueryEndpointsErr)
	}
	for _, endpoint := range endpoints {
		if _, lstatErr := os.Lstat(endpoint.Path); !errors.Is(lstatErr, os.ErrNotExist) {
			t.Fatal("partial startup left an owned socket", endpoint.Name, lstatErr)
		}
	}
	after, err := os.Stat(parent)
	if err != nil || before.Mode() != after.Mode() {
		t.Fatal("permission repair modified the parent", err)
	}
}

func TestQueryEndpointCleanupPreservesReplacement(t *testing.T) {
	endpoints := queryFixture(t, 1, func(context.Context, net.Conn) error { return nil })
	set, err := PrepareQueryEndpoints(nil, endpoints, netutil.Limits{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			if stopErr := set.Stop(); stopErr != nil {
				t.Error(stopErr)
			}
		}
	})
	if renameErr := os.Rename(endpoints[0].Path, endpoints[0].Path+".owned"); renameErr != nil {
		t.Fatal(renameErr)
	}
	if writeFileErr := os.WriteFile(endpoints[0].Path, []byte("replacement"), 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	stopErr := set.Stop()
	stopped = true
	if stopErr == nil || !strings.Contains(stopErr.Error(), "inode replaced") {
		t.Fatal("replaced-inode diagnostic missing", stopErr)
	}
	body, err := os.ReadFile(endpoints[0].Path)
	if err != nil || string(body) != "replacement" {
		t.Fatal("replacement was removed/modified", string(body), err)
	}
}

type panickingQueryConn struct {
	net.Conn
}

func (panickingQueryConn) SetReadDeadline(time.Time) error {
	panic("connection deadline panic")
}

func TestWinbindQueryAdapterNilAndPanicRecovery(t *testing.T) {
	srv, err := NewServer(nil, filepath.Join(t.TempDir(), "pipe"), &mockHandler{})
	if err != nil {
		t.Fatal(err)
	}
	adapter := srv.QueryAdapter()
	if serveErr := adapter.Serve(t.Context(), nil); serveErr == nil {
		t.Fatal("expected error for nil connection")
	}
	if serveErr := adapter.Serve(t.Context(), panickingQueryConn{}); serveErr == nil || !strings.Contains(serveErr.Error(), "panicked") {
		t.Fatalf("expected recovered panic error from QueryAdapter.Serve, got %v", serveErr)
	}
}

func TestQueryEndpointsAggregateAndPerEndpointAdmission(t *testing.T) {
	for _, resource := range []string{"workers", "bytes", "connections", "endpoint"} {
		t.Run(resource, func(t *testing.T) {
			started := make(chan struct{}, 3)
			endpoints := queryFixture(t, 2, func(ctx context.Context, _ net.Conn) error {
				started <- struct{}{}
				<-ctx.Done()
				return nil
			})
			limits := netutil.Limits{MaxConnections: 4, MaxWorkers: 4, MaxBytes: 512}
			switch resource {
			case "workers":
				limits.MaxWorkers = 1
			case "bytes":
				limits.MaxBytes = 128
			case "connections":
				limits.MaxConnections = 1
			case "endpoint":
				endpoints[0].Limits.MaxWorkers = 1
			}
			set := runQueryFixture(t, endpoints, limits)
			queryDial(t, endpoints[0].Path)
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("first worker was not admitted")
			}
			target := endpoints[1].Path
			if resource == "endpoint" {
				target = endpoints[0].Path
			}
			rejected := queryDial(t, target)
			if err := rejected.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := rejected.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatal("excess work was queued instead of closed", err)
			}
			waitQuery(t, func() bool {
				admission := set.Admission()
				return admission.Connections == 1 && admission.Workers == 1 && admission.ReservedBytes == 128
			})
			if resource == "endpoint" {
				if set.Snapshot()[0].Admission.RejectedWork != 1 {
					t.Fatal("endpoint admission did not record rejection")
				}
				queryDial(t, endpoints[1].Path)
				select {
				case <-started:
				case <-time.After(5 * time.Second):
					t.Fatal("one endpoint's cap blocked another endpoint")
				}
			} else if set.Admission().RejectedWork+set.Admission().RejectedConnections != 1 {
				t.Fatal("aggregate rejection missing", set.Admission())
			}
			if err := set.Stop(); err != nil {
				t.Fatal(err)
			}
			status := set.Admission()
			if status.Connections != 0 || status.Workers != 0 || status.ReservedBytes != 0 || !status.Stopped || status.QueueDepth != 0 {
				t.Fatal("shutdown did not join/release all work", status)
			}
			for _, endpoint := range endpoints {
				if _, err := os.Lstat(endpoint.Path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("shutdown left owned socket", err)
				}
			}
		})
	}
}

func TestQueryEndpointActivationValidationAndOwnership(t *testing.T) {
	for _, variant := range []string{"valid", "unmatched", "missing", "address", "mode", "inode-alias"} {
		t.Run(variant, func(t *testing.T) {
			endpoints := queryFixture(t, 1, func(context.Context, net.Conn) error { return nil })
			endpoints[0].ActivationName = "first"
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: endpoints[0].Path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}

			listener.SetUnlinkOnClose(false)
			t.Cleanup(func() { closeSocketFixture(t, listener) })
			if chmodErr := os.Chmod(endpoints[0].Path, 0o600); chmodErr != nil {
				t.Fatal(chmodErr)
			}
			originalPath := endpoints[0].Path
			activated := map[string]net.Listener{"first": listener}
			switch variant {
			case "unmatched":
				activated = map[string]net.Listener{"other": listener}
			case "missing":
				endpoints[0].ActivationName = "absent"
			case "address":
				endpoints[0].Path += "-wrong"
				if linkErr := os.Link(originalPath, endpoints[0].Path); linkErr != nil {
					t.Fatal(linkErr)
				}
			case "mode":
				endpoints[0].Mode = 0o666
			case "inode-alias":
				second := endpoints[0]
				second.Name, second.Path, second.ActivationName = "second", originalPath+"-alias", "second"
				if linkReplacementErr := os.Link(originalPath, second.Path); linkReplacementErr != nil {
					t.Fatal(linkReplacementErr)
				}
				activated["second"] = listener
				endpoints = append(endpoints, second)
			}
			set, err := PrepareQueryEndpoints(nil, endpoints, netutil.Limits{}, activated)
			switch {
			case variant == "valid":
				if err != nil {
					t.Fatal(err)
				}
				status := set.Snapshot()
				if stopEndpointsErr := set.Stop(); stopEndpointsErr != nil {
					t.Error(stopEndpointsErr)
				}
				if len(status) != 1 || !status[0].Activated {
					t.Fatal("expected exactly one activated endpoint", status)
				}
			case err == nil:
				if stopErr := set.Stop(); stopErr != nil {
					t.Error(stopErr)
				}
				t.Fatal("invalid activation accepted")
			}
			if _, err := os.Lstat(originalPath); err != nil {
				t.Fatal("closed activation unlinked externally owned inode", err)
			}
			if _, err := listener.Accept(); !errors.Is(err, net.ErrClosed) {
				t.Fatal("activation descriptor leaked", err)
			}
		})
	}
}
