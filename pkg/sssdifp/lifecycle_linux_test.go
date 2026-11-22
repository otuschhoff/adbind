//go:build linux

package sssdifp

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/otuschhoff/adbind/internal/dbustest"
	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/queryaccess"
)

func TestInfoPipeNameCollisionDoesNotReplaceExistingOwner(t *testing.T) {
	socket := dbustest.Start(t)
	owner, err := dbus.Connect("unix:path=" + socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := owner.Close(); closeErr != nil {
			t.Errorf("close existing bus owner: %v", closeErr)
		}
	})
	if reply, requestNameErr := owner.RequestName(Name, dbus.NameFlagDoNotQueue); requestNameErr != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatal(reply, requestNameErr)
	}
	source, _ := querytest.New(t)
	defer source.Retire()
	policy, err := queryaccess.NewPolicy(queryaccess.InfoPipe, []uint32{uint32(os.Geteuid())})
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{Socket: socket, Profile: "debian12-amd64", Policy: policy, Borrow: func(ctx context.Context, fn func(context.Context, *identityquery.Service) error) error {
		return fn(ctx, source)
	}}
	if _, err := Start(t.Context(), opts); err == nil {
		t.Fatal("InfoPipe replaced or queued behind active name")
	}
	var name string
	if err := owner.BusObject().CallWithContext(t.Context(), "org.freedesktop.DBus.GetNameOwner", 0, Name).Store(&name); err != nil || name != owner.Names()[0] {
		t.Fatal("existing bus ownership changed", name, owner.Names(), err)
	}
}

func TestInfoPipeUnavailableSourceDeadlineAndRetiredFence(t *testing.T) {
	for _, mode := range []string{"missing-source", "skipped-callback", "deadline", "retired", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			var source atomic.Pointer[identityquery.Service]
			_, client, svc, _ := fixture(t, true, func(opts *Options, _ *querytest.Backend) {
				switch mode {
				case "missing-source":
					opts.Borrow = func(ctx context.Context, fn func(context.Context, *identityquery.Service) error) error {
						return fn(ctx, nil)
					}
				case "skipped-callback":
					opts.Borrow = func(context.Context, func(context.Context, *identityquery.Service) error) error { return nil }
				case "deadline":
					opts.Limits.RequestTimeout = 10 * time.Millisecond
					opts.Borrow = func(ctx context.Context, _ func(context.Context, *identityquery.Service) error) error {
						<-ctx.Done()
						return ctx.Err()
					}
				case "cancelled":
					opts.Borrow = func(context.Context, func(context.Context, *identityquery.Service) error) error {
						return context.Canceled
					}
				case "retired":
					original := opts.Borrow
					opts.Borrow = func(ctx context.Context, fn func(context.Context, *identityquery.Service) error) error {
						return original(ctx, func(ctx context.Context, s *identityquery.Service) error {
							source.Store(s)
							s.Retire()
							return fn(ctx, s)
						})
					}
				}
			})
			want := "org.freedesktop.DBus.Error.Failed"
			switch mode {
			case "deadline":
				want = "org.freedesktop.DBus.Error.Timeout"
			case "retired":
				want = "org.freedesktop.DBus.Error.LimitsExceeded"
			case "cancelled":
				want = "org.freedesktop.DBus.Error.Disconnected"
			}
			err := rpc(t, client, dbus.ObjectPath(string(Root)+"/Users"), Name+".Users.FindByName", "missing").Err
			if busName(t, err) != want {
				t.Fatal("failure became success or absence", mode, err)
			}
			if mode == "retired" && source.Load() != svc {
				t.Fatal("fixture did not retire actual owner")
			}
		})
	}
}

func TestInfoPipeFinalFenceRefusesRetirementAndChangingRevision(t *testing.T) {
	for _, mode := range []string{"retirement", "revision"} {
		for _, account := range []string{"alice", "missing"} {
			t.Run(mode+"/"+account, func(t *testing.T) {
				var current *identityquery.Service
				var fences atomic.Int32
				_, client, _, _ := fixture(t, true, func(opts *Options, backend *querytest.Backend) {
					var err error
					current, err = identityquery.New([]identityquery.Scope{{
						DNSName: "example.test", Primary: true,
						Open: func(ctx context.Context) (identityquery.Backend, func() error) {
							view := *backend
							view.Context = ctx
							return &view, func() error {
								fences.Add(1)
								if mode == "revision" {
									return ldapattr.ErrIdentityChanged
								}
								current.Retire()
								return nil
							}
						},
					}})
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(current.Retire)
					opts.Borrow = func(ctx context.Context, fn func(context.Context, *identityquery.Service) error) error {
						return fn(ctx, current)
					}
				})
				err := rpc(t, client, dbus.ObjectPath(string(Root)+"/Users"), Name+".Users.FindByName", account).Err
				if busName(t, err) != "org.freedesktop.DBus.Error.LimitsExceeded" || fences.Load() != map[string]int32{"revision": 2, "retirement": 1}[mode] {
					t.Fatal("final fence published stale success or authoritative absence", mode, account, fences.Load(), err)
				}
			})
		}
	}
}

func TestInfoPipeAuthenticNameLossStopsService(t *testing.T) {
	service, _, _, _ := fixture(t, true, nil)
	service.incoming(&dbus.Message{Type: dbus.TypeSignal, Headers: map[dbus.HeaderField]dbus.Variant{
		dbus.FieldSender: dbus.MakeVariant(":1.999"), dbus.FieldInterface: dbus.MakeVariant("org.freedesktop.DBus"), dbus.FieldMember: dbus.MakeVariant("NameLost"),
	}, Body: []any{Name}})
	if !service.Snapshot().Connected {
		t.Fatal("peer signal could retire bus ownership")
	}
	_, err := service.conn.ReleaseName(Name)
	select {
	case <-service.Done():
	case <-time.After(time.Second):
		t.Fatal("bus name loss did not stop service", err)
	}
	if service.Snapshot().Connected {
		t.Fatal("lost bus name reported healthy")
	}
}

func TestInfoPipeSharedBudgetAndContextBoundedShutdown(t *testing.T) {
	work := netutil.NewWork(netutil.Limits{MaxBytes: netutil.InfoPipeRequestBytes})
	if !work.Acquire(netutil.InfoPipeRequestBytes) {
		t.Fatal("fixture admission")
	}
	service, client, _, backend := fixture(t, true, func(opts *Options, _ *querytest.Backend) { opts.Work = work })
	err := rpc(t, client, Root, Name+".ListDomains").Err
	if busName(t, err) != "org.freedesktop.DBus.Error.LimitsExceeded" || backend.Calls.Load() != 0 {
		t.Fatal("InfoPipe bypassed occupied shared budget", err)
	}
	work.Release(netutil.InfoPipeRequestBytes)
	var paths []dbus.ObjectPath
	if err := rpc(t, client, Root, Name+".ListDomains").Store(&paths); err != nil || len(paths) != 1 {
		t.Fatal(paths, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := service.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if service.Snapshot().Connected {
		t.Fatal("closed bus reported connected")
	}
	if err := service.Close(ctx); err != nil {
		t.Fatal("shutdown not idempotent", err)
	}
}

func TestInfoPipeProjectionAndPathBounds(t *testing.T) {
	for _, text := range []string{"example.test", "a_b", "démo.test", "123", "a-b"} {
		decoded, err := unescape(escape(text))
		if err != nil || decoded != text {
			t.Fatal(text, decoded, err)
		}
	}
	for _, path := range []dbus.ObjectPath{dbus.ObjectPath(string(Root) + "/Users/example_2etest/00"), dbus.ObjectPath(string(Root) + "/Users/example_2etest/4294967295"), dbus.ObjectPath(string(Root) + "/Users/example_2Etest/1")} {
		if _, err := parseObject(path); err == nil {
			t.Fatal("noncanonical path accepted", path)
		}
	}
	for _, n := range []int{MaxText, MaxText + 1} {
		err := boundedReply([]any{map[string]dbus.Variant{"gecos": dbus.MakeVariant(strings.Repeat("x", n))}})
		if (err == nil) != (n == MaxText) {
			t.Fatal(n, err)
		}
	}
	values := make([]dbus.ObjectPath, MaxMembers+1)
	for i := range values {
		values[i] = Root
	}
	if err := boundedReply([]any{values}); identityquery.CodeOf(err) != identityquery.TooLarge {
		t.Fatal("oversized membership", err)
	}
	if err := publicError(errors.New("sensitive diagnostic")); strings.Contains(err.Error(), "sensitive") {
		t.Fatal("private error leaked", err)
	}
	if err := publicError(dbus.NewError("private.ProviderError", []any{"sensitive diagnostic"})); strings.Contains(err.Error(), "sensitive") {
		t.Fatal("provider bus error escaped public boundary", err)
	}
}
