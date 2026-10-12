package sspimachine

import (
	"testing"
)

func TestSSPIPinnedDCMayUseDisjointDNSNamespace(t *testing.T) {
	opts, source := fakeMachine(t)
	opts.DC = "dc.network.test"
	source.session.proof.Server = "ldap/dc.network.test@EXAMPLE.TEST"
	if err := validateOptions(opts); err != nil {
		t.Fatal("DNS suffix was confused with Kerberos authority", err)
	}
	client := newFakeClient(t, opts, source)
	token, more, err := client.InitSecContext("ldap/dc.network.test@EXAMPLE.TEST", nil)
	clear(token)
	if err != nil || !more {
		t.Fatal(err)
	}
	token, more, err = client.InitSecContext("ldap/dc.network.test@EXAMPLE.TEST", []byte("server"))
	clear(token)
	if err != nil || more {
		t.Fatal("exact mutual SPN was rejected because of its DNS suffix", err)
	}
	negotiate(t, client, source.session.peer)
	identity, err := client.Identity()
	if err != nil || identity.Principal != "HOST$@EXAMPLE.TEST" {
		t.Fatal("disjoint DNS target changed machine authority", identity, err)
	}
}
