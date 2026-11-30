//go:build linux

package server

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/queryaccess"
)

func TestAuthorizeQueryPeerRequiresVerifiedIdentity(t *testing.T) {
	policy, err := queryaccess.NewPolicy(queryaccess.SSH, []uint32{0, 1234})
	if err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{nil, context.Background(), context.WithValue(context.Background(), queryPeerKey{}, QueryPeer{UID: 0})} {
		if err := AuthorizeQueryPeer(ctx, policy); !errors.Is(err, fs.ErrPermission) {
			t.Fatal("missing or invalid kernel credentials authorized", err)
		}
	}
	for _, uid := range []uint32{0, 1234, 4321} {
		ctx := context.WithValue(context.Background(), queryPeerKey{}, QueryPeer{PID: 123, UID: uid})
		if err := AuthorizeQueryPeer(ctx, policy); (err == nil) != (uid == 0 || uid == 1234) {
			t.Fatal("verified caller policy mismatch", uid, err)
		}
	}
}

func TestQueryEndpointCallerAuthorizationBeforeAdapter(t *testing.T) {
	uid := int64(os.Geteuid())
	if uid < 0 {
		t.Fatalf("effective UID %d is not representable in kernel peer credentials", uid)
		return
	}
	if uid > math.MaxUint32 {
		t.Fatalf("effective UID %d is not representable in kernel peer credentials", uid)
		return
	}
	callerUID := uint32(uid)
	for _, kind := range []string{"sssd-ssh", "sssd-sudo"} {
		for _, allow := range []bool{false, true} {
			t.Run(kind+map[bool]string{false: "/denied", true: "/allowed"}[allow], func(t *testing.T) {
				var calls atomic.Int32
				endpoints := queryFixture(t, 1, func(ctx context.Context, conn net.Conn) error {
					calls.Add(1)
					peer, ok := QueryPeerFromContext(ctx)
					if !ok || peer.UID != callerUID {
						return errors.New("request identity replaced kernel caller")
					}
					_, err := conn.Write([]byte("allowed"))
					return err
				})
				endpoints[0].Kind = kind
				if allow {
					family := queryaccess.SSH
					if kind == "sssd-sudo" {
						family = queryaccess.Sudo
					}
					policy, err := queryaccess.NewPolicy(family, []uint32{callerUID})
					if err != nil {
						t.Fatal(err)
					}
					endpoints[0].Access = policy
				}
				set := runQueryFixture(t, endpoints, netutil.Limits{})
				conn := queryDial(t, endpoints[0].Path)
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				reply, err := io.ReadAll(conn)
				if err != nil {
					t.Fatal("authorization did not close/drain the connection", err)
				}
				if allow && string(reply) != "allowed" || !allow && len(reply) != 0 {
					t.Fatal("wrong caller access result", string(reply))
				}
				waitQuery(t, func() bool { return set.Admission().Connections == 0 })
				status := set.Snapshot()[0]
				wantCalls, wantDenials := int32(0), uint64(1)
				if allow {
					wantCalls, wantDenials = 1, 0
				}
				if calls.Load() != wantCalls || status.AccessDenials != wantDenials ||
					status.PeerFailures != 0 || status.ServeErrors != 0 || status.Admission.Workers != 0 || status.Admission.ReservedBytes != 0 {
					t.Fatal("denial invoked provider, hid errors or leaked resources", calls.Load(), status)
				}
			})
		}
	}
}

func TestQueryEndpointRejectsCrossFamilyPoliciesAndUnknownKinds(t *testing.T) {
	for _, kind := range []string{"sssd-ssh", "sssd-sudo", "unknown"} {
		endpoints := queryFixture(t, 1, func(context.Context, net.Conn) error {
			t.Error("unvalidated endpoint reached adapter")
			return nil
		})
		policy, err := queryaccess.NewPolicy(queryaccess.NSS, nil)
		if err != nil {
			t.Fatal(err)
		}
		endpoints[0].Kind, endpoints[0].Access = kind, policy
		if set, err := PrepareQueryEndpoints(nil, endpoints, netutil.Limits{}, nil); err == nil {
			if err := set.Stop(); err != nil {
				t.Error(err)
			}
			t.Fatal("public policy or unknown kind bypassed sensitive family")
		}
		if _, err := os.Lstat(endpoints[0].Path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("invalid access policy touched filesystem", err)
		}
	}
}
