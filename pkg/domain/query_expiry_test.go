package domain

import (
	"errors"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestComposedQueryFenceRejectsElapsedAttributeExpiryWithoutAWrite(t *testing.T) {
	user := posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	d := identityDomain(t, user)
	record, found, err := ldapcache.LoadObjectRecordByDN(user.DN)
	if err != nil || !found {
		t.Fatalf("missing expiry fixture: %v", err)
	}
	expiry := time.Now().Add(300 * time.Millisecond)
	record.AttributeExpiry["uidnumber"] = expiry
	if err := persist.Global().SetJSONWithExpiry("ldap:obj:v2:example.test:cn=alice,dc=example,dc=test", &record, record.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	fence := d.QueryFence()
	if err := fence(); err != nil {
		t.Fatalf("fresh fence failed: %v", err)
	}
	revision := persist.Global().Revision()
	timer := time.NewTimer(time.Until(expiry))
	defer timer.Stop()
	<-timer.C
	if persist.Global().Revision() != revision {
		t.Fatal("expiry test unexpectedly used a write")
	}
	if err := fence(); !errors.Is(err, ldapattr.ErrIdentityChanged) || !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("composed result survived attribute expiry without a store revision: %v", err)
	}
}
