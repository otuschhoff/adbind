package sspimachine

import (
	"bytes"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestSSPIDirectoryProofRejectsWrongOrDisabledAccounts(t *testing.T) {
	for _, mutate := range []func(*ldap.Entry){
		func(entry *ldap.Entry) { entry.DN = "CN=HOST,DC=other,DC=test" },
		func(entry *ldap.Entry) { entry.DN = "DC=example,DC=test" },
		func(entry *ldap.Entry) { entry.DN = "not-a-DN" },
		func(entry *ldap.Entry) { replaceAttribute(entry, "sAMAccountName", []string{"OTHER$"}) },
		func(entry *ldap.Entry) { replaceAttribute(entry, "sAMAccountName", []string{"HOST$", "HOST$"}) },
		func(entry *ldap.Entry) { replaceAttribute(entry, "objectClass", []string{"user"}) },
		func(entry *ldap.Entry) { replaceAttribute(entry, "userAccountControl", []string{"4098"}) },
		func(entry *ldap.Entry) { replaceAttribute(entry, "userAccountControl", []string{"512"}) },
		func(entry *ldap.Entry) { replaceAttribute(entry, "userAccountControl", []string{"12288"}) },
		func(entry *ldap.Entry) { replaceAttribute(entry, "userAccountControl", []string{"malformed"}) },
		func(entry *ldap.Entry) { replaceAttribute(entry, "userAccountControl", []string{"4096", "4096"}) },
		func(entry *ldap.Entry) { replaceAttribute(entry, "objectGUID", []string{string(make([]byte, 16))}) },
		func(entry *ldap.Entry) { replaceAttribute(entry, "objectGUID", []string{"short"}) },
		func(entry *ldap.Entry) { replaceAttribute(entry, "objectSid", []string{"malformed"}) },
		func(entry *ldap.Entry) { replaceAttribute(entry, "objectSid", []string{string(make([]byte, 28))}) },
		func(entry *ldap.Entry) {
			entry.Attributes = append(entry.Attributes, ldap.NewEntry("", map[string][]string{"SAMACCOUNTNAME": {"OTHER$"}}).Attributes[0])
		},
		func(entry *ldap.Entry) { entry.Attributes = append(entry.Attributes, nil) },
	} {
		opts, source := fakeMachine(t)
		client := newFakeClient(t, opts, source)
		establish(t, client)
		negotiate(t, client, source.session.peer)
		entry := fakeAccount()
		mutate(entry)
		if err := client.confirmDirectory(entry); err == nil || source.session.closeCount != 1 {
			t.Fatal("unproven directory machine identity retained native credentials", entry.DN, err)
		}
		if _, err := client.Identity(); err == nil {
			t.Fatal("failed directory verification preserved authority")
		}
	}
}

func TestSSPIDirectoryAttributesAreCaseInsensitive(t *testing.T) {
	opts, source := fakeMachine(t)
	client := newFakeClient(t, opts, source)
	establish(t, client)
	negotiate(t, client, source.session.peer)
	entry := fakeAccount()
	for _, attribute := range entry.Attributes {
		attribute.Name = strings.ToUpper(attribute.Name)
	}
	if err := client.confirmDirectory(entry); err != nil {
		t.Fatal("valid LDAP attribute casing was rejected", err)
	}
}
func replaceAttribute(entry *ldap.Entry, name string, values []string) {
	replacement := ldap.NewEntry(entry.DN, map[string][]string{name: values}).Attributes[0]
	for index, attribute := range entry.Attributes {
		if attribute.Name == name {
			entry.Attributes[index] = replacement
			return
		}
	}
	entry.Attributes = append(entry.Attributes, replacement)
}

func TestSSPIScopesConfirmedDirectoryObjectNotOnlyAccountName(t *testing.T) {
	opts, source := fakeMachine(t)
	client := newFakeClient(t, opts, source)
	establish(t, client)
	negotiate(t, client, source.session.peer)
	first, err := client.Identity()
	if err != nil || first.ObjectSID != "S-1-5-21-5-7-6-1001" || first.ObjectGUID != "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a" {
		t.Fatal("directory identity was not captured", first, err)
	}
	entry := fakeAccount()
	replaceAttribute(entry, "objectGUID", []string{string(bytes.Repeat([]byte{43}, 16))})
	if err := client.confirmDirectory(entry); err == nil || source.session.closeCount != 1 {
		t.Fatal("AD object replacement did not retire native authority", err)
	}
	second := first
	second.ObjectGUID = "2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b"
	if first.Scope() == second.Scope() {
		t.Fatal("replacement AD object retained cached credential scope")
	}
}
