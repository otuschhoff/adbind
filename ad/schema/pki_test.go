package schema_test

import (
	"testing"

	"github.com/otuschhoff/adbind/ad/schema"
)

func TestPKIEnrollmentServiceWireNames(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		got  string
		want string
	}{
		{name: "object class", got: schema.ObjectClassPKIEnrollmentService, want: "pKIEnrollmentService"},
		{name: "cn", got: schema.AttrCN, want: "cn"},
		{name: "display name", got: schema.AttrDisplayName, want: "displayName"},
		{name: "dns host name", got: schema.AttrDNSHostName, want: "dNSHostName"},
		{name: "certificate templates", got: schema.AttrCertificateTemplates, want: "certificateTemplates"},
		{name: "ca certificate", got: schema.AttrCACertificate, want: "cACertificate"},
		{name: "ca certificate dn", got: schema.AttrCACertificateDN, want: "cACertificateDN"},
		{name: "flags", got: schema.AttrFlags, want: "flags"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.got != tt.want {
				t.Fatalf("wire name = %q, want %q", tt.got, tt.want)
			}
		})
	}
}
