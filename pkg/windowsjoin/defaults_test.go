package windowsjoin

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

func TestResolveOptionsPreservesDiscoveryErrorCause(t *testing.T) {
	t.Parallel()

	sources := defaultSources(t)
	cause := errors.New("lookup unavailable")
	sources.server = func(context.Context, string) (string, error) {
		return "", cause
	}
	opts, err := resolveOptions(t.Context(), Options{Domain: "example.test", User: "operator"}, sources)
	if opts != (Options{}) || !errors.Is(err, cause) {
		t.Fatalf("discovery error did not retain its cause: options=%+v, error=%v", opts, err)
	}
}

func TestResolveOptionsPreservesPromptErrorCause(t *testing.T) {
	t.Parallel()

	sources := defaultSources(t)
	cause := errors.New("input unavailable")
	sources.prompt = func(string) (string, error) { return "", cause }
	opts, err := resolveOptions(t.Context(), Options{}, sources)
	if opts != (Options{}) || !errors.Is(err, cause) || !strings.Contains(err.Error(), "read delegated authority username") {
		t.Fatalf("want zero options and contextual prompt error, got %+v, %v", opts, err)
	}
}

func defaultSources(t *testing.T) optionSources {
	t.Helper()
	return optionSources{
		domain: func() (string, error) { return "AD.Example.COM", nil },
		short:  func() (string, error) { return "WINDOWSHOST", nil },
		paths: func(o Options) (string, string, error) {
			if o.Resume != "" {
				return o.Keytab, `C:\ProgramData\adbind-provisioning\secrets\ownership.json`, nil
			}
			return `C:\ProgramData\adbind-provisioning\secrets\adbind.keytab`,
				`C:\ProgramData\adbind-provisioning\secrets\ownership.json`, nil
		},
		server: func(ctx context.Context, domain string) (string, error) {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > 10*time.Second || domain != "ad.example.com" {
				t.Fatal("unbounded or incorrect server discovery", domain)
			}
			return "DC.AD.EXAMPLE.COM.", nil
		},
		prompt: func(label string) (string, error) {
			if !strings.Contains(label, "username") {
				t.Fatal("unexpected domain prompt")
			}
			return "delegate", nil
		},
	}
}

func TestJoinDefaultsAndMachinePrincipal(t *testing.T) {
	o, err := resolveOptions(t.Context(), Options{DryRun: true}, defaultSources(t))
	if err != nil || o.Domain != "ad.example.com" || o.Server != "dc.ad.example.com" ||
		o.Account != "_WINDOWSHOST$" || o.OU != "CN=Computers,DC=ad,DC=example,DC=com" ||
		o.User != "delegate@AD.EXAMPLE.COM" || o.Keytab == "" || o.OwnershipRecord == "" {
		t.Fatal("incorrect default options", o, err)
	}
	p, err := BuildPlan(o, "WINDOWSHOST")
	if err != nil || p.Principal != "_WINDOWSHOST$@AD.EXAMPLE.COM" || p.ReadOnlyAD {
		t.Fatal("default plan not valid", p, err)
	}
	object := Identity{KVNO: 2}
	data := fixtureKeytab(p, object)
	defer clear(data)
	if validateCandidateErr := validateCandidate(p, object, data); validateCandidateErr != nil {
		t.Fatal("underscored principal not usable by provisioning", validateCandidateErr)
	}
	k := keytab.New()
	if unmarshalKeytabErr := k.Unmarshal(data); unmarshalKeytabErr != nil {
		t.Fatal(unmarshalKeytabErr)
	}
	defer func() {
		for _, entry := range k.Entries {
			clear(entry.Key.KeyValue)
		}
	}()
	selected, err := keytabutil.SelectPrincipal(keytabutil.Metadata(k), p.Principal, "WINDOWSHOST", p.Realm)
	if err != nil || selected.Principal != p.Principal {
		t.Fatal("underscored principal incompatible with service selection", selected, err)
	}
}

func TestExplicitJoinOptionsDoNotDiscoverOrPrompt(t *testing.T) {
	o := testOptions()
	resolved, err := resolveOptions(t.Context(), o, optionSources{})
	if err != nil || resolved != o {
		t.Fatal("explicit inputs changed or need discovery", resolved, err)
	}
	for _, user := range []string{"delegate@alternate.example.com", `AD\delegate`} {
		o.User = user
		resolved, err := resolveOptions(t.Context(), o, optionSources{})
		if err != nil || resolved.User != user {
			t.Fatal("qualified username was changed", resolved, err)
		}
	}
}

func TestDomainPromptAndDefaultAccountBounds(t *testing.T) {
	for _, detected := range []string{"", "WORKGROUP"} {
		sources := defaultSources(t)
		sources.domain = func() (string, error) { return detected, nil }
		var prompts []string
		sources.prompt = func(label string) (string, error) {
			prompts = append(prompts, label)
			if strings.Contains(label, "DNS domain") {
				return "ad.example.com", nil
			}
			return "delegate", nil
		}
		if _, err := resolveOptions(t.Context(), Options{}, sources); err != nil || len(prompts) != 2 {
			t.Fatal("missing host domain did not prompt", prompts, err)
		}
	}
	for _, length := range []int{14, 15} {
		sources := defaultSources(t)
		sources.short = func() (string, error) { return strings.Repeat("A", length), nil }
		o, err := resolveOptions(t.Context(), Options{}, sources)
		if length == 14 {
			if err != nil || len(strings.TrimSuffix(o.Account, "$")) != 15 {
				t.Fatal("maximum default account length rejected", err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "--account") {
			t.Fatal("overlong identity truncated or accepted", o, err)
		}
	}
}

func TestJoinDefaultFailuresAndResume(t *testing.T) {
	for _, failure := range []string{"domain", "short", "paths", "prompt", "server", "bad domain", "bad username", "cancelled"} {
		t.Run(failure, func(t *testing.T) {
			sources := defaultSources(t)
			cause := errors.New("discovery unavailable")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch failure {
			case "domain":
				sources.domain = func() (string, error) { return "", cause }
			case "short":
				sources.short = func() (string, error) { return "", cause }
			case "paths":
				sources.paths = func(Options) (string, string, error) { return "", "", cause }
			case "prompt":
				sources.prompt = func(string) (string, error) { return "", cause }
			case "server":
				sources.server = func(context.Context, string) (string, error) { return "", cause }
			case "bad domain":
				sources.domain = func() (string, error) { return "", nil }
				sources.prompt = func(string) (string, error) { return "not-a-domain", nil }
			case "bad username":
				sources.prompt = func(string) (string, error) { return "delegate@", nil }
			case "cancelled":
				cancel()
			}
			if _, err := resolveOptions(ctx, Options{}, sources); err == nil {
				t.Fatal("resolution failure became default success")
			}
		})
	}
	sources := defaultSources(t)
	sources.short = func() (string, error) { t.Fatal("resume guessed a new account"); return "", nil }
	o, err := resolveOptions(t.Context(), Options{Resume: strings.Repeat("a", 32)}, sources)
	if err != nil || o.Account != "" || o.OU != "" || o.Keytab != "" || o.OwnershipRecord == "" {
		t.Fatal("resume acquired new-operation defaults", o, err)
	}
	if _, err := BuildPlan(o, "WINDOWSHOST"); err != nil {
		t.Fatal("resolved resume not valid", err)
	}
}

func TestDomainDCDiscovery(t *testing.T) {
	for _, test := range []struct {
		name    string
		records []*net.SRV
		want    string
	}{
		{"priority", []*net.SRV{
			{Target: "dc2.ad.example.com.", Port: 389, Priority: 20},
			{Target: "DC1.AD.EXAMPLE.COM.", Port: 389, Priority: 10},
		}, "dc1.ad.example.com"},
		{"reject foreign and wrong port", []*net.SRV{
			{Target: "evil.example.org.", Port: 389},
			{Target: "dc.ad.example.com.", Port: 636},
			nil,
		}, ""},
		{"no records", nil, ""},
		{"too many", make([]*net.SRV, 129), ""},
		{"weighted order", []*net.SRV{
			{Target: "dc2.ad.example.com.", Port: 389},
			{Target: "dc1.ad.example.com.", Port: 389},
		}, "dc2.ad.example.com"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, err := discoverServer(t.Context(), "ad.example.com", func(_ context.Context, service, protocol, domain string) (string, []*net.SRV, error) {
				if service != "ldap" || protocol != "tcp" || domain != "dc._msdcs.ad.example.com" {
					t.Fatal("incorrect DC SRV question")
				}
				return "", test.records, nil
			})
			if test.want == "" {
				if err == nil || !strings.Contains(err.Error(), "--server") {
					t.Fatal("invalid discovery did not require explicit recovery", server, err)
				}
			} else if err != nil || server != test.want {
				t.Fatal("incorrect DC selected", server, err)
			}
		})
	}
}

func TestJoinDiscoveryFailuresAndCancellationBoundaries(t *testing.T) {
	cause := errors.New("DNS unavailable")
	if _, err := discoverServer(t.Context(), "ad.example.com",
		func(context.Context, string, string, string) (string, []*net.SRV, error) {
			return "", nil, cause
		}); !errors.Is(err, cause) {
		t.Fatal("DNS error lost", err)
	}
	for _, stage := range []string{"domain", "paths", "prompt", "server"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			sources := defaultSources(t)
			switch stage {
			case "domain":
				sources.domain = func() (string, error) { cancel(); return "ad.example.com", nil }
				sources.short = func() (string, error) { t.Fatal("cancelled domain continued"); return "", nil }
			case "paths":
				sources.paths = func(Options) (string, string, error) { cancel(); return "keytab", "ownership", nil }
				sources.prompt = func(string) (string, error) { t.Fatal("cancelled paths prompted"); return "", nil }
			case "prompt":
				sources.prompt = func(string) (string, error) { cancel(); return "delegate", nil }
				sources.server = func(context.Context, string) (string, error) { t.Fatal("cancelled prompt discovered"); return "", nil }
			case "server":
				sources.server = func(context.Context, string) (string, error) { cancel(); return "dc.ad.example.com", nil }
			}
			if _, err := resolveOptions(ctx, Options{}, sources); !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation hidden", err)
			}
		})
	}
	sources := defaultSources(t)
	sources.server = func(ctx context.Context, _ string) (string, error) {
		<-ctx.Done()
		return "dc.ad.example.com", nil
	}
	if _, err := resolveOptions(t.Context(), Options{Timeout: time.Second}, sources); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("discovery deadline ignored", err)
	}
}
