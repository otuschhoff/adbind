package sspimachine

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/ldap/v3"
)

const (
	fixtureMachineSID  = "S-1-5-21-66067-84281096-8388863-300"
	fixtureMachineGUID = "01020304111221228000ff0005060708"
)

func fixtureMachineAccount() *ldap.Entry {
	entry := fakeAccount()
	replaceAttribute(entry, "objectGUID", []string{"\x01\x02\x03\x04\x11\x12\x21\x22\x80\x00\xff\x00\x05\x06\x07\x08"})
	replaceAttribute(entry, "objectSid", []string{string([]byte{
		1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 19, 2, 1, 0, 8, 7, 6, 5, 255, 0, 128, 0, 44, 1, 0, 0,
	})})
	return entry
}

func TestSSPIMachineDecoderBaseline(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		edit func(*ldap.Entry)
		want bool
	}{
		{name: "workstation trust", want: true},
		{name: "server trust", edit: func(e *ldap.Entry) {
			replaceAttribute(e, "userAccountControl", []string{"8192"})
		}, want: true},
		{name: "optioned sibling ignored", edit: func(e *ldap.Entry) {
			replaceAttribute(e, "objectGUID;binary", []string{"ignored"})
		}, want: true},
		{name: "optioned only is missing", edit: func(e *ldap.Entry) {
			e.Attributes = slices.DeleteFunc(e.Attributes, func(a *ldap.EntryAttribute) bool {
				return a.Name == "objectGUID"
			})
			replaceAttribute(e, "objectGUID;binary", []string{string(bytes.Repeat([]byte{1}, 16))})
		}},
		{name: "disabled workstation", edit: func(e *ldap.Entry) {
			replaceAttribute(e, "userAccountControl", []string{"4098"})
		}},
		{name: "normal user and workstation bits", edit: func(e *ldap.Entry) {
			replaceAttribute(e, "userAccountControl", []string{"4608"})
		}},
		{name: "wrong sid authority", edit: func(e *ldap.Entry) {
			raw := slices.Clone(e.GetRawAttributeValue("objectSid"))
			raw[7] = 4
			replaceAttribute(e, "objectSid", []string{string(raw)})
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			entry := fixtureMachineAccount()
			if tt.edit != nil {
				tt.edit(entry)
			}
			sid, guid, ok := confirmedMachineIDs(entry, "host")
			if !tt.want {
				if ok || sid != "" || guid != "" {
					t.Fatalf("rejected row returned sid=%q guid=%q ok=%t", sid, guid, ok)
				}
				return
			}
			if !ok || sid != fixtureMachineSID || guid != fixtureMachineGUID {
				t.Fatalf("machine scope sid=%q guid=%q ok=%t; want %q and %q", sid, guid, ok, fixtureMachineSID, fixtureMachineGUID)
			}
		})
	}
}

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

func TestSSPIDirectoryProofRejectsChangedSID(t *testing.T) {
	t.Parallel()

	opts, source := fakeMachine(t)
	client := newFakeClient(t, opts, source)
	establish(t, client)
	negotiate(t, client, source.session.peer)
	entry := fakeAccount()
	rawSID := slices.Clone(entry.GetRawAttributeValue("objectSid"))
	rawSID[24] ^= 1
	replaceAttribute(entry, "objectSid", []string{string(rawSID)})

	err := client.confirmDirectory(entry)
	protection, ok := errors.AsType[*ldaptransport.ProtectionError](err)
	if !ok || protection.Host != opts.DC || source.session.closeCount != 1 {
		t.Fatalf("SID change did not retire authority for the pinned DC: %v; closes=%d", err, source.session.closeCount)
	}
	if _, identityErr := client.Identity(); identityErr == nil {
		t.Fatal("machine identity still available after SID change")
	}
}

func TestMachineAccountSearchCannotCrossNamingContexts(t *testing.T) {
	request := machineAccountSearch("DC=example,DC=test", "HOST*)(objectClass=*)")
	if request.BaseDN != "DC=example,DC=test" || request.Scope != ldap.ScopeWholeSubtree ||
		request.DerefAliases != ldap.NeverDerefAliases || request.SizeLimit != 1 || request.TimeLimit != 2 || request.TypesOnly ||
		request.Filter != "(&(objectClass=computer)(sAMAccountName=HOST\\2a\\29\\28objectClass=\\2a\\29$))" ||
		!slices.Equal(request.Attributes, []string{"objectClass", "objectGUID", "objectSid", "sAMAccountName", "userAccountControl"}) ||
		len(request.Controls) != 1 {
		t.Fatal("machine lookup did not retain exact bounded authority", request)
	}
	control, ok := request.Controls[0].(*ldap.ControlString)
	if !ok || control.ControlType != "1.2.840.113556.1.4.1339" || !control.Criticality || control.ControlValue != "" {
		t.Fatal("machine lookup could generate subordinate naming-context referrals")
	}
}
