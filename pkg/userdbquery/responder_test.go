package userdbquery

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func fixture(t testing.TB, enumeration bool) (*Responder, *querytest.Backend) {
	t.Helper()
	service, backend := querytest.New(t)
	t.Cleanup(service.Retire)
	r, err := NewWithOptions("fedora44-amd64", querytest.Borrow(service), netutil.Limits{}, Options{Enumeration: enumeration})
	if err != nil {
		t.Fatal(err)
	}
	return r, backend
}

func request(t testing.TB, method, parameters string, more bool) *protocol.UserDBRequest {
	t.Helper()
	body := `{"method":"` + protocol.UserDBInterface + "." + method + `","parameters":` + parameters
	if more {
		body += `,"more":true`
	}
	result, err := protocol.ParseUserDBRequest([]byte(body + "}"))
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func messages(t testing.TB, reply []byte) []map[string]json.RawMessage {
	t.Helper()
	if len(reply) == 0 || reply[len(reply)-1] != 0 {
		t.Fatal("missing final NUL", string(reply))
	}
	var result []map[string]json.RawMessage
	for _, frame := range bytes.Split(reply[:len(reply)-1], []byte{0}) {
		var message map[string]json.RawMessage
		if err := json.Unmarshal(frame, &message); err != nil {
			t.Fatal(err, string(frame))
		}
		result = append(result, message)
	}
	return result
}

func requireError(t testing.TB, r *Responder, query *protocol.UserDBRequest, name string) {
	t.Helper()
	reply, err := r.Respond(context.Background(), query)
	frames := messages(t, reply)
	if err == nil || len(frames) != 1 || string(frames[0]["error"]) != `"`+name+`"` || frames[0]["continues"] != nil {
		t.Fatal("wrong terminal error", string(reply), err)
	}
}

const serviceParameter = `"service":"io.adbind.UserDatabase"`

func TestUserDBConstructionAndCapabilities(t *testing.T) {
	r, _ := fixture(t, false)
	for _, test := range []struct {
		profile string
		borrow  identityquery.Borrow
		limits  netutil.Limits
		options Options
	}{
		{"auto", r.borrow, netutil.Limits{}, Options{}},
		{"fedora44-amd64", nil, netutil.Limits{}, Options{}},
		{"fedora44-amd64", r.borrow, netutil.Limits{MaxBytes: netutil.UserDBConnectionBytes - 1}, Options{}},
		{"fedora44-amd64", r.borrow, netutil.Limits{}, Options{Service: "io.systemd.Multiplexer"}},
	} {
		if _, err := NewWithOptions(test.profile, test.borrow, test.limits, test.options); err == nil {
			t.Fatal("invalid provider construction succeeded", test)
		}
	}
	for _, profile := range protocol.UserDBProfiles() {
		for _, enumeration := range []bool{false, true} {
			caps, err := OptionsCapabilities(profile.ID(), Options{Enumeration: enumeration})
			want := 5
			if enumeration {
				want = 8
			}
			if err != nil || len(caps) != want {
				t.Fatal("capabilities disagree with selected policy", caps, err)
			}
		}
	}
	if _, err := OptionsCapabilities("auto", Options{}); err == nil {
		t.Fatal("unknown profile exposed capabilities")
	}
	var absentContext context.Context
	if err := r.Serve(absentContext, nil); err == nil {
		t.Fatal("missing transport lifecycle accepted")
	}
	if reply, err := r.Respond(absentContext, nil); reply != nil || err == nil {
		t.Fatal("missing request lifecycle accepted", reply, err)
	}
	for _, query := range []*protocol.UserDBRequest{{}, {Method: protocol.UserDBInterface + ".GetUserRecord", More: true, Oneway: true}} {
		if reply, err := r.Respond(t.Context(), query); reply != nil || err == nil {
			t.Fatal("invalid direct request produced a reply", reply, err)
		}
	}
}

func TestUserDBPublicRecordsAndIntersectingSelectors(t *testing.T) {
	r, _ := fixture(t, false)
	for _, parameters := range []string{`"userName":"alice@example.test"`, `"uid":20001`, `"userName":"alice@example.test","uid":20001`} {
		reply, err := r.Respond(t.Context(), request(t, "GetUserRecord", "{"+serviceParameter+","+parameters+"}", false))
		expected := "{\"parameters\":{\"record\":{\"userName\":\"alice@example.test\",\"uid\":20001,\"gid\":21001,\"realName\":\"Alice Example\",\"homeDirectory\":\"/home/alice\",\"shell\":\"/bin/bash\",\"service\":\"io.adbind.UserDatabase\"},\"incomplete\":false}}\x00"
		if err != nil || string(reply) != expected {
			t.Fatal("public canonical user changed", string(reply), err)
		}
	}
	reply, err := r.Respond(t.Context(), request(t, "GetGroupRecord", "{"+serviceParameter+`,"gid":21002}`, false))
	if err != nil || !bytes.Contains(reply, []byte(`"members":["alice@example.test","bob@example.test"]`)) {
		t.Fatal("canonical native group projection", string(reply), err)
	}
	for _, test := range []struct{ method, selector, error string }{
		{"GetUserRecord", `"userName":"alice"`, "NoRecordFound"},
		{"GetUserRecord", `"userName":"Alice@example.test"`, "NoRecordFound"},
		{"GetUserRecord", `"uid":0`, "NoRecordFound"},
		{"GetGroupRecord", `"gid":0`, "NoRecordFound"},
		{"GetUserRecord", `"userName":"missing@example.test","uid":25000`, "NoRecordFound"},
		{"GetUserRecord", `"userName":"missing@example.test","uid":20001`, "ConflictingRecordFound"},
		{"GetUserRecord", `"userName":"alice@example.test","uid":25000`, "ConflictingRecordFound"},
		{"GetUserRecord", `"userName":"alice@example.test","uid":20002`, "ConflictingRecordFound"},
		{"GetGroupRecord", `"groupName":"primary@example.test","gid":21002`, "ConflictingRecordFound"},
		{"GetGroupRecord", `"groupName":"missing@example.test","gid":21002`, "ConflictingRecordFound"},
	} {
		requireError(t, r, request(t, test.method, "{"+serviceParameter+","+test.selector+"}", false), protocol.UserDBInterface+"."+test.error)
	}
}

func TestUserDBStreamingAndAllMembershipSelectors(t *testing.T) {
	r, backend := fixture(t, true)
	for _, method := range []string{"GetUserRecord", "GetGroupRecord", "GetMemberships"} {
		reply, err := r.Respond(t.Context(), request(t, method, "{"+serviceParameter+"}", true))
		frames := messages(t, reply)
		if err != nil || len(frames) < 2 {
			t.Fatal(method, string(reply), err)
		}
		for i, frame := range frames {
			if (string(frame["continues"]) == "true") != (i != len(frames)-1) || frame["parameters"] == nil {
				t.Fatal("stream did not finish on final real item", string(reply))
			}
		}
	}
	// Alice is explicitly listed in her POSIX primary; Bob's primary GID
	// alone must not invent an additional membership edge.
	for _, test := range []struct {
		parameters string
		more       bool
		count      int
	}{
		{`"userName":"alice@example.test"`, true, 2},
		{`"userName":"bob@example.test"`, true, 1},
		{`"groupName":"extra@example.test"`, true, 2},
		{`"userName":"alice@example.test","groupName":"primary@example.test"`, false, 1},
	} {
		reply, err := r.Respond(t.Context(), request(t, "GetMemberships", "{"+serviceParameter+","+test.parameters+"}", test.more))
		if err != nil || len(messages(t, reply)) != test.count {
			t.Fatal(test, string(reply), err)
		}
	}
	requireError(t, r, request(t, "GetMemberships", "{"+serviceParameter+`,"userName":"bob@example.test","groupName":"primary@example.test"}`, false), protocol.UserDBInterface+".NoRecordFound")
	if usage := backend.EnumerationUsage(); usage.Leases != 0 || usage.Bytes != 0 {
		t.Fatal("preflight retained a source lease", usage)
	}
	backend.Users, backend.Groups = nil, nil
	for _, method := range []string{"GetUserRecord", "GetGroupRecord", "GetMemberships"} {
		requireError(t, r, request(t, method, "{"+serviceParameter+"}", true), protocol.UserDBInterface+".NoRecordFound")
	}
}

func TestUserDBExplicitErrorsBeforeBorrowAndEnumerationGates(t *testing.T) {
	r, backend := fixture(t, false)
	for _, test := range []struct{ method, parameters, code string }{
		{"GetUserRecord", `{}`, protocol.UserDBInterface + ".BadService"},
		{"GetGroupRecord", `{"service":"io.systemd.Multiplexer"}`, protocol.UserDBInterface + ".BadService"},
		{"GetUserRecord", "{" + serviceParameter + `,"userName":null}`, "org.varlink.service.InvalidParameter"},
		{"GetUserRecord", "{" + serviceParameter + `,"uid":-1}`, "org.varlink.service.InvalidParameter"},
		{"GetUserRecord", "{" + serviceParameter + `,"uid":4294967295}`, "org.varlink.service.InvalidParameter"},
		{"GetUserRecord", "{" + serviceParameter + `,"fuzzyNames":["alice"]}`, "org.varlink.service.InvalidParameter"},
		{"GetUserRecord", "{" + serviceParameter + `,"userName":""}`, "org.varlink.service.InvalidParameter"},
		{"GetUserRecord", "{" + serviceParameter + "}", protocol.UserDBInterface + ".EnumerationNotSupported"},
		{"GetMemberships", "{" + serviceParameter + "}", protocol.UserDBInterface + ".EnumerationNotSupported"},
		{"GetMemberships", "{" + serviceParameter + `,"userName":"alice@example.test"}`, "org.varlink.service.ExpectedMore"},
		{"SetPassword", "{" + serviceParameter + `,"password":"never-read"}`, "org.varlink.service.MethodNotFound"},
	} {
		requireError(t, r, request(t, test.method, test.parameters, false), test.code)
	}
	requireError(t, r, &protocol.UserDBRequest{Method: "other.Interface.Method"}, "org.varlink.service.InterfaceNotFound")
	if backend.Calls.Load() != 0 {
		t.Fatal("disabled, malformed or secret operation borrowed a provider")
	}
	r.options.Enumeration = true
	requireError(t, r, request(t, "GetUserRecord", "{"+serviceParameter+"}", false), "org.varlink.service.ExpectedMore")
	r.options.Enumeration = false
	reply, err := r.Respond(t.Context(), request(t, "GetMemberships", "{"+serviceParameter+`,"userName":"alice@example.test"}`, true))
	if err != nil || len(messages(t, reply)) != 2 {
		t.Fatal("point membership incorrectly requires global enumeration", string(reply), err)
	}
}

func TestUserDBPreflightFailuresAndFinalNegativeBorrowFence(t *testing.T) {
	for _, scenario := range []string{"provider", "late-field", "record-count", "borrow-final", "borrow-early", "borrow-silent"} {
		t.Run(scenario, func(t *testing.T) {
			r, backend := fixture(t, true)
			query := request(t, "GetUserRecord", "{"+serviceParameter+"}", true)
			switch scenario {
			case "provider":
				backend.Fail = errors.New("private backend diagnostic")
			case "late-field":
				backend.Users[1].Shell = strings.Repeat("x", protocol.UserDBMaxString+1)
			case "record-count":
				backend.Users = make([]*ldapattr.UserInfo, identityquery.EnumerationMaxRecords+1)
			case "borrow-final":
				base := r.borrow
				r.borrow = func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
					if err := base(ctx, read); err != nil {
						t.Fatal("semantic absence skipped final borrow fence", err)
					}
					return context.DeadlineExceeded
				}
				query = request(t, "GetUserRecord", "{"+serviceParameter+`,"userName":"missing@example.test"}`, false)
			case "borrow-early":
				r.borrow = func(context.Context, func(context.Context, *identityquery.Service) error) error { return absence() }
			case "borrow-silent":
				r.borrow = func(context.Context, func(context.Context, *identityquery.Service) error) error { return nil }
			}
			reply, err := r.Respond(t.Context(), query)
			if err == nil || bytes.Contains(reply, []byte(`"record"`)) || bytes.Contains(reply, []byte(`"continues"`)) ||
				!bytes.Contains(reply, []byte(`"error":"io.systemd.UserDatabase.ServiceNotAvailable"`)) || bytes.Contains(reply, []byte("private backend diagnostic")) {
				t.Fatal("failure became partial stream/absence or leaked diagnostics", string(reply), err)
			}
			if usage := backend.EnumerationUsage(); usage.Leases != 0 || usage.Bytes != 0 {
				t.Fatal("failed preflight leaked source lease", usage)
			}
		})
	}
}

func TestUserDBEscapedGroupJSONIsBoundedBeforeMarshal(t *testing.T) {
	r, backend := fixture(t, false)
	backend.Users = nil
	backend.Groups = backend.Groups[:1]
	backend.Groups[0].Members = nil
	for i := range 300 {
		name := fmt.Sprintf("user%04d", i) + strings.Repeat("<", 400)
		backend.Users = append(backend.Users, &ldapattr.UserInfo{Username: name, UID: uint32(30000 + i), GID: 21001})
		backend.Groups[0].Members = append(backend.Groups[0].Members, name)
	}
	reply, err := r.Respond(t.Context(), request(t, "GetGroupRecord", "{"+serviceParameter+`,"gid":21001}`, false))
	if identityquery.CodeOf(err) != identityquery.TooLarge || bytes.Contains(reply, []byte(`"record"`)) ||
		!bytes.Contains(reply, []byte("ServiceNotAvailable")) {
		t.Fatal("escaped JSON bypassed working-set preflight", len(reply), err)
	}
}

func TestUserDBPublicFieldsCannotSilentlyAcquireConsumerDefaults(t *testing.T) {
	for _, test := range []struct {
		field, value string
		valid        bool
	}{
		{"home", "", false},
		{"home", "home/alice", false},
		{"home", "/home//alice", false},
		{"home", "/home/./alice", false},
		{"home", "/home/x/../alice", false},
		{"home", "/home/ali:ce", false},
		{"home", "/", true},
		{"home", "/home/alice/", true},
		{"shell", "", false},
		{"shell", "/bin//sh", false},
		{"shell", "/bin/./sh", false},
		{"shell", "/bin/x/../sh", false},
		{"shell", "bash", true},
		{"shell", "bin/sh", true},
		{"shell", "/bin/sh/", true},
	} {
		t.Run(test.field+"="+test.value, func(t *testing.T) {
			r, backend := fixture(t, true)
			if test.field == "home" {
				backend.Users[1].HomeDirectory = test.value
			} else {
				backend.Users[1].Shell = test.value
			}
			query := request(t, "GetUserRecord", "{"+serviceParameter+"}", true)
			reply, err := r.Respond(t.Context(), query)
			if test.valid {
				if err != nil || !bytes.Contains(reply, []byte(`"realName":""`)) {
					t.Fatal("faithful path/empty GECOS rejected or omitted", string(reply), err)
				}
				return
			}
			if identityquery.CodeOf(err) != identityquery.InvalidMapping || bytes.Contains(reply, []byte(`"record"`)) ||
				!bytes.Contains(reply, []byte("ServiceNotAvailable")) {
				t.Fatal("unrepresentable late record became consumer-defaulted/partial success", string(reply), err)
			}
		})
	}
}

func TestUserDBGECOSCannotBeSilentlyMangledByNativeDecoder(t *testing.T) {
	for _, value := range []string{"Bob:Office", "Bob,Office", ""} {
		t.Run(value, func(t *testing.T) {
			r, backend := fixture(t, true)
			backend.Users[1].Gecos = value
			reply, err := r.Respond(t.Context(), request(t, "GetUserRecord", "{"+serviceParameter+"}", true))
			if strings.Contains(value, ":") {
				if identityquery.CodeOf(err) != identityquery.InvalidMapping || bytes.Contains(reply, []byte(`"record"`)) ||
					!bytes.Contains(reply, []byte("ServiceNotAvailable")) {
					t.Fatal("GECOS mangling became positive/partial stream", string(reply), err)
				}
				return
			}
			expected, marshalErr := json.Marshal(value)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			if err != nil || !bytes.Contains(reply, append([]byte(`"realName":`), expected...)) {
				t.Fatal("representable GECOS changed", string(reply), err)
			}
		})
	}
}

func TestUserDBCoreIntrospectionIsBoundedPublicAndProviderIndependent(t *testing.T) {
	r, backend := fixture(t, false)
	core := func(method, parameters string) *protocol.UserDBRequest {
		query, err := protocol.ParseUserDBRequest([]byte(`{"method":"org.varlink.service.` + method + `","parameters":` + parameters + "}"))
		if err != nil {
			t.Fatal(err)
		}
		return query
	}
	reply, err := r.Respond(t.Context(), core("GetInfo", "{}"))
	if err != nil || !bytes.Contains(reply, []byte(`"interfaces":["io.systemd.UserDatabase","org.varlink.service"]`)) ||
		bytes.Contains(reply, []byte(protocol.UserDBService)) {
		t.Fatal("provider basename was confused with an interface", string(reply), err)
	}
	for _, name := range []string{protocol.UserDBInterface, protocol.UserDBCoreInterface} {
		reply, err := r.Respond(t.Context(), core("GetInterfaceDescription", `{"interface":"`+name+`"}`))
		if err != nil || !bytes.Contains(reply, []byte("interface "+name)) || len(reply) >= protocol.UserDBMaxResponse {
			t.Fatal("missing/bad interface description", string(reply), err)
		}
	}
	requireError(t, r, core("GetInterfaceDescription", `{"interface":"io.adbind.UserDatabase"}`), "org.varlink.service.InterfaceNotFound")
	requireError(t, r, core("GetInterfaceDescription", "{}"), "org.varlink.service.InvalidParameter")
	requireError(t, r, core("GetInfo", `{"service":"io.adbind.UserDatabase"}`), "org.varlink.service.InvalidParameter")
	requireError(t, r, core("Unknown", "{}"), "org.varlink.service.MethodNotFound")
	if backend.Calls.Load() != 0 {
		t.Fatal("public introspection borrowed directory authority")
	}
}

func TestUserDBErrorClassificationDefaultsAndCanceledPublication(t *testing.T) {
	r, _ := fixture(t, false)
	defaults, err := New("fedora44-amd64", r.borrow, netutil.Limits{})
	if err != nil || defaults.ConnectionReservation() != netutil.UserDBConnectionBytes || defaults.options.Service != protocol.UserDBService {
		t.Fatal("default owned provider or working set changed", defaults, err)
	}
	if _, err := OptionsCapabilities("fedora44-amd64", Options{Service: "io.systemd.Multiplexer"}); err == nil {
		t.Fatal("invalid provider advertised capabilities")
	}
	for name, code := range map[string]identityquery.Code{
		"NoRecordFound": identityquery.NotFound, "ConflictingRecordFound": identityquery.Ambiguous,
		"EnumerationNotSupported": identityquery.Unsupported, "ServiceNotAvailable": identityquery.Unavailable,
		"BadService": identityquery.InvalidRequest,
	} {
		err := applicationError(name)
		if err.Error() != protocol.UserDBInterface+"."+name || identityquery.CodeOf(err) != code {
			t.Fatal("wire errors lost semantic/metric classification", err, identityquery.CodeOf(err))
		}
	}
	for _, missing := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		base := r.borrow
		borrow := func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
			err := base(ctx, read)
			cancel()
			return err
		}
		canceled, err := New("fedora44-amd64", borrow, netutil.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		name := "alice@example.test"
		if missing {
			name = "missing@example.test"
		}
		reply, err := canceled.Respond(ctx, request(t, "GetUserRecord", "{"+serviceParameter+`,"userName":"`+name+`"}`, false))
		cancel()
		if reply != nil || !errors.Is(err, context.Canceled) {
			t.Fatal("late cancellation published record or absence", reply, err)
		}
	}
}

func TestUserDBNullableSelectorsFollowExactOriginalWorkerProfiles(t *testing.T) {
	base, _ := fixture(t, true)
	for _, profile := range protocol.UserDBProfiles() {
		r, err := NewWithOptions(profile.ID(), base.borrow, netutil.Limits{}, Options{Enumeration: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, test := range []struct{ method, id string }{{"GetUserRecord", "uid"}, {"GetGroupRecord", "gid"}} {
			query := request(t, test.method, "{"+serviceParameter+`,"`+test.id+`":null}`, true)
			if !profile.NumericNullAsOmitted() {
				requireError(t, r, query, "org.varlink.service.InvalidParameter")
				continue
			}
			reply, err := r.Respond(t.Context(), query)
			if err != nil || len(messages(t, reply)) != 2 {
				t.Fatal("numeric null did not select complete enumeration", profile.ID(), string(reply), err)
			}
		}
		for _, test := range []struct{ method, key string }{{"GetUserRecord", "userName"}, {"GetGroupRecord", "groupName"}} {
			requireError(t, r, request(t, test.method, "{"+serviceParameter+`,"`+test.key+`":null}`, false), "org.varlink.service.InvalidParameter")
		}
	}
}

func TestUserDBMembershipEnvelopeBytesCannotPublishPartialStream(t *testing.T) {
	r, backend := fixture(t, true)
	backend.Groups = backend.Groups[:1]
	backend.Groups[0].Name = strings.Repeat("<", 100)
	backend.Groups[0].Members = nil
	backend.Users = nil
	prototype, err := json.Marshal(struct {
		UserName  string `json:"userName"`
		GroupName string `json:"groupName"`
	}{"u0000@example.test", backend.Groups[0].Name + "@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	count := protocol.UserDBMaxResponse/len(prototype) - 1
	if count*(len(prototype)+len(`{"parameters":,"continues":true}`)+1) <= protocol.UserDBMaxResponse {
		t.Fatal("fixture does not cross actual envelope-inclusive stream threshold")
	}
	for i := range count {
		name := fmt.Sprintf("u%04d", i)
		backend.Users = append(backend.Users, &ldapattr.UserInfo{Username: name, UID: uint32(30000 + i), GID: 21001})
		backend.Groups[0].Members = append(backend.Groups[0].Members, name)
	}
	reply, err := r.Respond(t.Context(), request(t, "GetMemberships", "{"+serviceParameter+"}", true))
	if identityquery.CodeOf(err) != identityquery.TooLarge || bytes.Contains(reply, []byte(`"userName"`)) ||
		!bytes.Contains(reply, []byte("ServiceNotAvailable")) {
		t.Fatal("envelope overhead escaped complete-stream preflight", len(reply), err)
	}
}

func TestUserDBPersistentPipeliningAndOneway(t *testing.T) {
	r, _ := fixture(t, true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	server, client := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- errors.Join(r.Serve(ctx, server), server.Close()) }()
	defer func() {
		if err := client.Close(); err != nil {
			t.Errorf("close userdb test client: %v", err)
		}
	}()
	if err := client.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	oneway := `{"method":"io.systemd.UserDatabase.GetUserRecord","parameters":{` + serviceParameter + `,"uid":20001},"oneway":true}` + "\x00"
	point := `{"method":"io.systemd.UserDatabase.GetUserRecord","parameters":{` + serviceParameter + `,"uid":20002}}` + "\x00"
	writeDone := make(chan error, 1)
	go func() { _, err := client.Write([]byte(oneway + point + point)); writeDone <- err }()
	reader := bufio.NewReader(client)
	for range 2 {
		reply, err := reader.ReadBytes(0)
		if err != nil || !bytes.Contains(reply, []byte("bob@example.test")) || bytes.Contains(reply, []byte("alice@example.test")) {
			t.Fatal("oneway replied or buffered request was lost", string(reply), err)
		}
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func FuzzUserDBSemanticRequest(f *testing.F) {
	f.Add([]byte(`{"method":"io.systemd.UserDatabase.GetUserRecord","parameters":{"service":"io.adbind.UserDatabase","uid":20001}}`))
	f.Add([]byte(`{"method":"io.systemd.UserDatabase.GetMemberships","parameters":{"service":"io.adbind.UserDatabase"},"more":true}`))
	f.Add([]byte(`{"method":"org.varlink.service.GetInfo"}`))
	f.Add([]byte(`{"method":"org.varlink.service.GetInterfaceDescription","parameters":{"interface":"io.systemd.UserDatabase"}}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		query, err := protocol.ParseUserDBRequest(body)
		if err != nil {
			return
		}
		defer query.Clear()
		r, _ := fixture(t, true)
		reply, _ := r.Respond(t.Context(), query)
		if len(reply) > protocol.UserDBMaxResponse {
			t.Fatal("response exceeded bound")
		}
		if reply != nil {
			messages(t, reply)
		}
	})
}

func TestUserDBGroupMemberCancellationAndErrorParamsJSON(t *testing.T) {
	service, _ := querytest.New(t)
	t.Cleanup(service.Retire)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := groupRecord(canceled, service, &ldapattr.GroupInfo{
		Name:    "devs",
		Domain:  "example.test",
		GID:     21001,
		Members: []string{"alice"},
	}, protocol.UserDBService); !errors.Is(err, context.Canceled) {
		t.Fatalf("groupRecord(canceled) = %v, want context.Canceled", err)
	}

	reply, err := errorReply(applicationError("NoRecordFound"))
	if err == nil || !bytes.Contains(reply, []byte(`"parameters":{}`)) {
		t.Fatalf("errorReply(NoRecordFound) = (%q, %v), want explicit empty parameters object", reply, err)
	}
	paramReply, paramErr := errorReply(invalidParameter("uid"))
	if paramErr == nil || !bytes.Contains(paramReply, []byte(`"parameter":"uid"`)) {
		t.Fatalf("errorReply(invalidParameter) = (%q, %v), want parameter field", paramReply, paramErr)
	}
}
