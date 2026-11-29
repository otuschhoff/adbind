//go:build linux

package sssdifp

import (
	"context"
	"errors"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/queryaccess"
	"github.com/otuschhoff/adbind/pkg/stats"
)

func effectiveUID(t testing.TB) uint32 {
	t.Helper()
	uid := int64(os.Geteuid())
	if uid >= 0 && uid <= math.MaxUint32 {
		return uint32(uid)
	}
	t.Fatalf("effective UID %d is outside the D-Bus uint32 range", uid)
	return 0
}

func fixture(t *testing.T, allowed bool, change func(*Options, *querytest.Backend)) (*Service, *dbus.Conn, *identityquery.Service, *querytest.Backend) {
	t.Helper()
	socket := privateBus(t)
	source, backend := querytest.New(t)
	t.Cleanup(source.Retire)
	uids := []uint32{}
	if allowed {
		uids = append(uids, effectiveUID(t))
	}
	policy, err := queryaccess.NewPolicy(queryaccess.InfoPipe, uids)
	if err != nil {
		t.Fatal(err)
	}
	options := Options{Socket: socket, Profile: "debian12-amd64", Policy: policy, Borrow: func(ctx context.Context, fn func(context.Context, *identityquery.Service) error) error {
		return fn(ctx, source)
	}}
	if change != nil {
		change(&options, backend)
	}
	service, err := Start(t.Context(), options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if closeErr := service.Close(ctx); closeErr != nil {
			t.Error(closeErr)
		}
	})
	client, err := dbus.Connect("unix:path=" + socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := client.Close(); err != nil {
			t.Error(err)
		}
	})
	return service, client, source, backend
}

func rpc(t *testing.T, client *dbus.Conn, path dbus.ObjectPath, method string, args ...any) *dbus.Call {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	return client.Object(Name, path).CallWithContext(ctx, method, 0, args...)
}

func busName(t testing.TB, err error) string {
	t.Helper()
	var value dbus.Error
	if errors.As(err, &value) {
		return value.Name
	}
	var pointer *dbus.Error
	if errors.As(err, &pointer) {
		return pointer.Name
	}
	t.Fatalf("expected named D-Bus error, got %v", err)
	return ""
}

func TestInfoPipeRealBusIdentityPropertiesAndMembership(t *testing.T) {
	_, client, _, backend := fixture(t, true, nil)
	for _, query := range []struct {
		kind, method string
		arg          any
		path         dbus.ObjectPath
	}{{"Users", "FindByName", "alice", userPath("example.test", 20001)}, {"Users", "FindByID", uint32(20001), userPath("example.test", 20001)}, {"Groups", "FindByName", "primary", groupPath("example.test", 21001)}, {"Groups", "FindByID", uint32(21001), groupPath("example.test", 21001)}} {
		var path dbus.ObjectPath
		if err := rpc(t, client, dbus.ObjectPath(string(Root)+"/"+query.kind), Name+"."+query.kind+"."+query.method, query.arg).Store(&path); err != nil || path != query.path {
			t.Fatal(query, path, err)
		}
	}
	var user map[string]dbus.Variant
	if err := rpc(t, client, userPath("example.test", 20001), properties+".GetAll", Name+".Users.User").Store(&user); err != nil {
		t.Fatal(err)
	}
	if len(user) != len(fieldsFor(object{kind: "user"})) || user["uidNumber"].Value() != uint32(20001) || user["name"].Value() != "alice@example.test" || user["domain"].Signature().String() != "o" || !reflect.DeepEqual(user["groups"].Value(), []dbus.ObjectPath{groupPath("example.test", 21001), groupPath("example.test", 21002)}) {
		t.Fatal(user)
	}
	var users dbus.Variant
	if err := rpc(t, client, groupPath("example.test", 21001), properties+".Get", Name+".Groups.Group", "users").Store(&users); err != nil || !reflect.DeepEqual(users.Value(), []dbus.ObjectPath{userPath("example.test", 20001)}) {
		t.Fatal("explicit group members, not all primary users", users, err)
	}
	var domains []dbus.ObjectPath
	if err := rpc(t, client, Root, Name+".ListDomains").Store(&domains); err != nil || !reflect.DeepEqual(domains, []dbus.ObjectPath{domainPath("example.test")}) {
		t.Fatal(domains, err)
	}
	var domain dbus.ObjectPath
	if err := rpc(t, client, Root, Name+".FindDomainByName", "EXAMPLE").Store(&domain); err != nil || domain != domainPath("example.test") {
		t.Fatal("configured alias", domain, err)
	}
	var value dbus.Variant
	if err := rpc(t, client, domain, properties+".Get", Name+".Domains", "name").Store(&value); err != nil || value.Value() != "example.test" {
		t.Fatal(value, err)
	}
	var text string
	if err := rpc(t, client, userPath("example.test", 20001), introspectable+".Introspect").Store(&text); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, `name="uidNumber" type="u" access="read"`) || strings.Contains(text, "extraAttributes") || strings.Contains(text, "UpdateGroupsList") {
		t.Fatal("introspection does not match allowlist", text)
	}
	if backend.Calls.Load() == 0 {
		t.Fatal("fixture never used identity owner")
	}
}

func TestInfoPipeDefaultDenyBeforeIntrospectionOrProviderAndNoCrossFamily(t *testing.T) {
	service, client, _, backend := fixture(t, false, nil)
	for _, call := range []struct {
		path   dbus.ObjectPath
		method string
		args   []any
	}{{Root, introspectable + ".Introspect", nil}, {Root, Name + ".ListDomains", nil}, {dbus.ObjectPath(string(Root) + "/Users"), Name + ".Users.FindByName", []any{"alice"}}, {Root, "org.freedesktop.DBus.Peer.Ping", nil}, {userPath("example.test", 20001), properties + ".Get", []any{Name + ".Users.User", "uidNumber"}}} {
		if err := rpc(t, client, call.path, call.method, call.args...).Err; busName(t, err) != "org.freedesktop.DBus.Error.AccessDenied" {
			t.Fatal(err)
		}
	}
	if backend.Calls.Load() != 0 || service.Snapshot().AccessDenials != 5 {
		t.Fatal("denied bus caller did work", backend.Calls.Load(), service.Snapshot())
	}
}

func TestInfoPipeUnknownAndControlMethodsFailBeforeProvider(t *testing.T) {
	_, client, _, backend := fixture(t, true, nil)
	for _, call := range []struct {
		path              dbus.ObjectPath
		method, errorName string
		args              []any
	}{
		{Root, Name + ".FindMonitor", "UnknownMethod", nil},
		{Root, Name + ".GetUserAttr", "UnknownMethod", []any{"alice", []string{"unicodePwd"}}},
		{dbus.ObjectPath(string(Root) + "/Users"), Name + ".Users.ListByName", "UnknownMethod", []any{"*", uint32(1)}},
		{userPath("example.test", 20001), Name + ".Cache.Object.Remove", "UnknownInterface", nil},
		{userPath("example.test", 20001), Name + ".Users.User.UpdateGroupsList", "UnknownMethod", nil},
		{userPath("example.test", 20001), properties + ".Get", "UnknownProperty", []any{Name + ".Users.User", "extraAttributes"}},
		{userPath("example.test", 20001), properties + ".Set", "PropertyReadOnly", []any{Name + ".Users.User", "uidNumber", dbus.MakeVariant(uint32(1))}},
		{dbus.ObjectPath(string(Root) + "/Users"), Name + ".Users.FindByID", "InvalidArgs", []any{"20001"}},
		{Root, "org.freedesktop.DBus.Peer.Ping", "UnknownInterface", nil},
		{"/unrelated", Name + ".ListDomains", "UnknownObject", nil},
	} {
		if err := rpc(t, client, call.path, call.method, call.args...).Err; busName(t, err) != "org.freedesktop.DBus.Error."+call.errorName {
			t.Fatal(call, err)
		}
	}
	if backend.Calls.Load() != 0 {
		t.Fatal("unsupported or private call reached source")
	}
}

func TestInfoPipeAbsenceErrorsAndFiniteMetrics(t *testing.T) {
	var counters stats.RequestCounters
	_, client, _, _ := fixture(t, true, func(opts *Options, _ *querytest.Backend) {
		opts.RequestCounters = &counters
	})
	before := counters.Snapshot()[6]
	err := rpc(t, client, dbus.ObjectPath(string(Root)+"/Users"), Name+".Users.FindByName", "missing").Err
	if busName(t, err) != "sbus.Error.NotFound" {
		t.Fatal(err)
	}
	until := time.Now().Add(time.Second)
	for counters.Snapshot()[6].Count < before.Count+1 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	after := counters.Snapshot()[6]
	if after.Service != "infopipe" || after.Count != before.Count+1 || after.Errors != before.Errors {
		t.Fatal(before, after)
	}
	_, client, source, _ := fixture(t, true, func(_ *Options, backend *querytest.Backend) {
		backend.Fail = errors.New("private directory diagnostic")
	})
	err = rpc(t, client, dbus.ObjectPath(string(Root)+"/Users"), Name+".Users.FindByName", "alice").Err
	if busName(t, err) != "org.freedesktop.DBus.Error.Failed" || strings.Contains(err.Error(), "private") {
		t.Fatal("source error leaked or became absence", err)
	}
	source.Retire()
	if err := rpc(t, client, dbus.ObjectPath(string(Root)+"/Users"), Name+".Users.FindByName", "missing").Err; busName(t, err) != "org.freedesktop.DBus.Error.LimitsExceeded" {
		t.Fatal("retired generation returned absence", err)
	}
}

func TestInfoPipeBoundedAdmissionLeavesBusRepliesLive(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	_, client, _, _ := fixture(t, true, func(opts *Options, _ *querytest.Backend) {
		original := opts.Borrow
		opts.Limits = netutil.Limits{MaxWorkers: 1, MaxBytes: netutil.InfoPipeRequestBytes}
		opts.Borrow = func(ctx context.Context, fn func(context.Context, *identityquery.Service) error) error {
			close(entered)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-release:
				return original(ctx, fn)
			}
		}
	})
	first := make(chan error, 1)
	go func() {
		first <- rpc(t, client, dbus.ObjectPath(string(Root)+"/Users"), Name+".Users.FindByName", "alice").Err
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("query did not enter source")
	}
	err := rpc(t, client, Root, Name+".ListDomains").Err
	if busName(t, err) != "org.freedesktop.DBus.Error.LimitsExceeded" {
		t.Fatal("busy request failed to receive an explicit error", err)
	}
	close(release)
	select {
	case err := <-first:
		if err != nil {
			t.Fatal("admission blocked sender credential replies", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("source request stuck")
	}
}
