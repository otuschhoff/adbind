package ldapcert

import (
	"testing"
	"time"
)

func TestGeneratedPEMSnapshotAdmission(t *testing.T) {
	opts := Options{Hostname: "fixture.example.test", Now: time.Now()}
	public, key, err := GeneratePEM(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	if err := ValidatePEM(public, key, opts); err != nil {
		t.Fatal("generated snapshot rejected", err)
	}
	opts.Hostname = "wrong.example.test"
	if err := ValidatePEM(public, key, opts); err == nil {
		t.Fatal("retained generated identity lacks the required hostname")
	}
	opts.CertificateFile = "operator.pem"
	opts.KeyFile = "operator.key"
	if err := ValidatePEM(public, key, opts); err != nil {
		t.Fatal("explicit material incorrectly required the machine hostname", err)
	}
	opts.Now = opts.Now.Add(400 * 24 * time.Hour)
	if err := ValidatePEM(public, key, opts); err == nil {
		t.Fatal("expired snapshot accepted")
	}
}
