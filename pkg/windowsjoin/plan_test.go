package windowsjoin

import (
	"strings"
	"testing"
	"time"
)

func testOptions() Options {
	return Options{
		Domain: "ad.example.com", Server: "dc.ad.example.com", Account: "ADBW20T01$",
		OU: "CN=Computers,DC=ad,DC=example,DC=com", User: "provisioner@ad.example.com",
		Keytab: `C:\Provisioning\candidate.keytab`, OwnershipRecord: `C:\Provisioning\ownership.json`,
	}
}

func TestBuildPlan(t *testing.T) {
	o := testOptions()
	o.DryRun = true
	p, err := BuildPlan(o, "WINDOWSHOST")
	if err != nil || p.Principal != "ADBW20T01$@AD.EXAMPLE.COM" || p.Timeout != time.Minute ||
		p.Mode != "create" || !p.DryRun || p.Permission != "unverified" || p.ReadOnlyAD {
		t.Fatalf("unexpected plan: %+v, %v", p, err)
	}
}

func TestUnsafeOptions(t *testing.T) {
	tests := map[string]func(*Options){
		"host account":            func(o *Options) { o.Account = "windowshost$" },
		"user account":            func(o *Options) { o.Account = "auser" },
		"long name":               func(o *Options) { o.Account = strings.Repeat("A", 16) + "$" },
		"SPN":                     func(o *Options) { o.Account = "host/other$" },
		"filter":                  func(o *Options) { o.Account = "A*)(*)$" },
		"other realm":             func(o *Options) { o.OU = "CN=Computers,DC=elsewhere,DC=com" },
		"domain root":             func(o *Options) { o.OU = "DC=ad,DC=example,DC=com" },
		"multi RDN":               func(o *Options) { o.OU = "OU=a+CN=b,DC=ad,DC=example,DC=com" },
		"non container":           func(o *Options) { o.OU = "UID=a,DC=ad,DC=example,DC=com" },
		"unbounded":               func(o *Options) { o.Timeout = 5*time.Minute + time.Nanosecond },
		"negative timeout":        func(o *Options) { o.Timeout = -time.Second },
		"missing authority":       func(o *Options) { o.User = "" },
		"log injection":           func(o *Options) { o.User = "admin\nsuccess" },
		"wrong DC":                func(o *Options) { o.Server = "dc.ad.example.com.attacker.invalid" },
		"URL":                     func(o *Options) { o.Server = "ldap://dc.ad.example.com" },
		"IP":                      func(o *Options) { o.Server = "127.0.0.1" },
		"missing output":          func(o *Options) { o.Keytab = "" },
		"same output":             func(o *Options) { o.OwnershipRecord = o.Keytab },
		"unacknowledged rotation": func(o *Options) { o.Rotate = true },
		"ambiguous modes":         func(o *Options) { o.Rotate, o.AdoptExisting = true, true },
		"creation identity":       func(o *Options) { o.AccountGUID = "11111111-1111-1111-1111-111111111111" },
		"unsafe resume":           func(o *Options) { o.Resume = strings.Repeat("a", 32) },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			o := testOptions()
			change(&o)
			if _, err := BuildPlan(o, "WINDOWSHOST"); err == nil {
				t.Fatal("unsafe options accepted")
			}
		})
	}
	if _, err := BuildPlan(testOptions(), ""); err == nil {
		t.Fatal("unknown host accepted")
	}
}

func TestExplicitModes(t *testing.T) {
	for _, mode := range []string{"adopt", "rotate"} {
		o := testOptions()
		o.AdoptExisting, o.Rotate = mode == "adopt", mode == "rotate"
		o.AccountGUID = "11111111-1111-1111-1111-111111111111"
		o.AccountSID = "S-1-5-21-5-7-6-1001"
		o.AcknowledgeAccountChange = true
		p, err := BuildPlan(o, "WINDOWSHOST")
		if err != nil || p.Mode != mode {
			t.Fatalf("%s: %+v %v", mode, p, err)
		}
	}
	o := testOptions()
	o.Account, o.OU, o.Keytab = "", "", ""
	o.Resume = strings.Repeat("a", 32)
	if p, err := BuildPlan(o, "WINDOWSHOST"); err != nil || p.Mode != "resume" {
		t.Fatalf("resume: %+v %v", p, err)
	}
}

func TestIdentityExcludesHostAliasesAndOtherContainers(t *testing.T) {
	p, err := BuildPlan(testOptions(), "WINDOWSHOST")
	if err != nil {
		t.Fatal(err)
	}
	host := Identity{GUID: "22222222-2222-2222-2222-222222222222", SID: "S-1-5-21-5-7-6-1000"}
	good := Identity{
		GUID: "11111111-1111-1111-1111-111111111111", SID: "S-1-5-21-5-7-6-1001",
		DN: "CN=ADBW20T01," + p.OU, Account: p.Account, USN: "123",
	}
	if err := good.Validate(p, host); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"guid", "sid", "account", "ou", "nested", "unknown host"} {
		t.Run(kind, func(t *testing.T) {
			bad, machine := good, host
			switch kind {
			case "guid":
				bad.GUID = host.GUID
			case "sid":
				bad.SID = host.SID
			case "account":
				bad.Account = "OTHER$"
			case "ou":
				bad.DN = "CN=ADBW20T01,OU=Other,DC=ad,DC=example,DC=com"
			case "nested":
				bad.DN = "CN=ADBW20T01,OU=Child," + p.OU
			case "unknown host":
				machine = Identity{}
			}
			if err := bad.Validate(p, machine); err == nil {
				t.Fatal("unsafe identity accepted")
			}
		})
	}
}
