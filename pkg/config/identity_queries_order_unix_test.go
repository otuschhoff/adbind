//go:build !windows

package config

import (
	"errors"
	"runtime"
	"testing"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestQueryEndpointErrorOrder(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Config)
		want   string
	}{
		{"provider policy before endpoint count", func(c *Config) {
			c.IdentityQueries.InfoPipe.Enabled = true
			c.IdentityQueries.Endpoints = make([]QueryEndpointConfig, MaxQueryEndpoints+1)
		}, "identity_queries.infopipe requires an exact frozen profile"},
		{"count before per-endpoint checks", func(c *Config) {
			c.IdentityQueries.Endpoints = make([]QueryEndpointConfig, MaxQueryEndpoints+1)
		}, "identity_queries supports at most 16 explicit endpoints"},
		{"reserved name before kind", func(c *Config) {
			c.IdentityQueries.Endpoints[0].Name = LegacyQueryEndpoint
			c.IdentityQueries.Endpoints[0].Kind = "unknown"
		}, "identity_queries: legacy endpoint/profile is reserved for socket_path/protocol_version"},
		{"resolution before topology across endpoints", func(c *Config) {
			c.IdentityQueries.Endpoints[0].Path = "relative"
			c.IdentityQueries.Endpoints = append(c.IdentityQueries.Endpoints,
				QueryEndpointConfig{Name: "second", Kind: "sssd-nss", Service: "not-userdb"})
		}, `identity_queries endpoint "second": service is only defined for userdb providers`},
		{"path before mode", func(c *Config) {
			c.IdentityQueries.Endpoints[0].Path = "relative"
			c.IdentityQueries.Endpoints[0].Mode = "0777"
		}, `identity_queries endpoint "first": unix socket requires a clean absolute path of at most 107 bytes`},
		{"limits before required provider", func(c *Config) {
			endpoint := &c.IdentityQueries.Endpoints[0]
			endpoint.Enabled = true
			endpoint.Kind = "sssd-sudo"
			endpoint.Limits = netutil.Limits{MaxWorkers: -1}
		}, `identity_queries endpoint "first" limits: endpoint limits must be non-negative and no greater than aggregate limits`},
		{"duplicate path before activation name", func(c *Config) {
			c.IdentityQueries.Endpoints[0].Path = c.SocketPath
			c.IdentityQueries.Endpoints[0].ActivationName = LegacyQueryEndpoint
		}, `identity_queries has duplicate name/path or a collision with the legacy listener: "first"`},
		{"disabled endpoints reserve activation names", func(c *Config) {
			first := &c.IdentityQueries.Endpoints[0]
			first.ActivationName = "provider"
			second := *first
			second.Name, second.Path = "second", "/run/adbind/second"
			c.IdentityQueries.Endpoints = append(c.IdentityQueries.Endpoints, second)
		}, `identity_queries endpoint "second" activation_name must be unique and non-reserved`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{
				SocketPath: "/run/adbind/legacy",
				IdentityQueries: &IdentityQueriesConfig{Endpoints: []QueryEndpointConfig{
					{Name: "first", Kind: "sssd-nss", Profile: "staged", Path: "/run/adbind/first"},
				}},
			}
			tt.change(cfg)
			got, err := cfg.EffectiveQueryEndpoints()
			if got != nil || err == nil || err.Error() != tt.want {
				t.Fatalf("got (%+v, %v), want nil endpoints and %q", got, err, tt.want)
			}
			if tt.name == "limits before required provider" && errors.Unwrap(err) == nil {
				t.Fatal("child limit error lost its cause")
			}
		})
	}
}

func TestQueryEndpointCodecGates(t *testing.T) {
	tests := []struct {
		kind, family string
	}{
		{kind: "winbind", family: "native winbind"},
		{kind: "sssd-nss", family: "SSSD"},
		{kind: "sssd-autofs", family: "SSSD"},
		{kind: "sssd-ssh", family: "SSSD"},
		{kind: "sssd-sudo", family: "SSSD"},
		{kind: "nslcd", family: "nslcd"},
		{kind: "userdb", family: "userdb"},
	}
	for _, tt := range tests {
		t.Run(tt.kind, func(t *testing.T) {
			path, service := "/run/adbind/query", ""
			if tt.kind == "userdb" {
				service = protocol.UserDBService
				path = "/run/adbind/" + service
			}
			cfg := &Config{
				SocketPath: "/run/adbind/legacy",
				IdentityQueries: &IdentityQueriesConfig{Endpoints: []QueryEndpointConfig{
					{Name: "staged", Kind: tt.kind, Path: path, Profile: "debian12-amd64"},
				}},
			}
			gate := ""
			if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
				gate = tt.family + " server is qualified only on Linux amd64"
			}
			assertStagedQueryGate(t, cfg, gate, service)
			cfg.IdentityQueries.Endpoints[0].Profile = "unknown"
			assertStagedQueryGate(t, cfg, "unknown "+tt.family+" profile; select an exact frozen tuple ID", service)
		})
	}
}

func assertStagedQueryGate(t *testing.T, cfg *Config, gate, service string) {
	t.Helper()
	got, err := cfg.EffectiveQueryEndpoints()
	if err != nil || len(got) != 2 || !got[0].Legacy {
		t.Fatalf("want legacy and staged endpoints, got (%+v, %v)", got, err)
	}
	staged := got[1]
	if staged.Enabled || staged.Legacy || staged.CodecAvailable != (gate == "") ||
		staged.RuntimeGate != gate || staged.Service != service {
		t.Fatalf("staged endpoint = %+v, want gate %q and service %q", staged, gate, service)
	}
	if cfg.IdentityQueries.Endpoints[0].Service != "" {
		t.Fatal("service default mutated input")
	}
}
