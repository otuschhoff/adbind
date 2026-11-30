package handlers

import (
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/identityquery"
)

func TestProductionAliasesExcludeGuessedDNSLabelsAndHonorExplicitNetbios(t *testing.T) {
	h := productionQueryHandler(t)
	cfg := &config.Config{Domain: config.DomainConfig{Name: "EXAMPLE", NameAuto: true, NetbiosName: "AD"}}
	scoped, err := NewDomainHandler(nil, h.domainObj, h.authBackend, "EXAMPLE", "example.test", 33, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scoped.getUserByName("EXAMPLE\\alice"); identityquery.CodeOf(err) != identityquery.InvalidRequest {
		t.Fatalf("DNS-label guess became a verified alias: %v", err)
	}
	for _, name := range []string{"AD\\alice", "alice@example.test"} {
		if user, err := scoped.getUserByName(name); err != nil || user.Username != "alice" {
			t.Fatalf("explicit/DNS qualifier: %+v %v", user, err)
		}
	}
	if _, err := NewDomainHandler(nil, h.domainObj, h.authBackend, "AD", "foreign.test", 33, cfg); err == nil {
		t.Fatal("handler used a different Domain owner's DNS scope")
	}
}
