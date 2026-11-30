package schema_test

import (
	"testing"

	"github.com/otuschhoff/adbind/ad/schema"
)

func TestAccountAttributeWireNames(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		got  string
		want string
	}{
		{name: "sam account name", got: schema.AttrSAMAccountName, want: "sAMAccountName"},
		{name: "object guid", got: schema.AttrObjectGUID, want: "objectGUID"},
		{name: "object sid", got: schema.AttrObjectSID, want: "objectSid"},
		{name: "account control", got: schema.AttrUserAccountControl, want: "userAccountControl"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.got != tt.want {
				t.Fatalf("wire name = %q, want %q", tt.got, tt.want)
			}
		})
	}
}
