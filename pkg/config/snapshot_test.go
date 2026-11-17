package config

import (
	"bytes"
	"testing"
)

func TestParseConfigPlanRetainsValidatedSnapshot(t *testing.T) {
	body := []byte("runtime:\n  profile: windows_proxy\ndomain:\n  dns_domain: EXAMPLE.TEST\n")
	before := bytes.Clone(body)
	cfg, err := ParseConfigPlan(body)
	if err != nil || cfg.Domain.DNSDomain != "example.test" || !bytes.Equal(body, before) {
		t.Fatal("snapshot parsing changed bytes or configuration semantics", err)
	}
	for _, invalid := range [][]byte{
		nil, make([]byte, (1<<20)+1), []byte("unknown: true\n"),
		append(bytes.Clone(body), []byte("---\nruntime: {}\n")...),
	} {
		if _, err := ParseConfigPlan(invalid); err == nil {
			t.Fatal("invalid snapshot was accepted")
		}
	}
}
