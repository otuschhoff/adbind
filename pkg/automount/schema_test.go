package automount

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/ldap/v3"
)

const fixtureBase = "OU=Linux,OU=Automount,DC=example,DC=test"

func object(dn string, classes []string, attributes map[string][]string) *ldap.Entry {
	guid := sha256.Sum256([]byte(dn))
	fields := map[string][]string{"objectClass": classes, "objectGUID": {string(guid[:16])}, "uSNChanged": {"1"}}
	for key, values := range attributes {
		fields[key] = values
	}
	return ldap.NewEntry(dn, fields)
}

func hierarchy(schema, base string, count int) (*ldap.Entry, []*ldap.Entry) {
	p, _ := profile(schema)
	root := object(base, []string{"top", "organizationalUnit"}, nil)
	masterDN, dataDN := "CN=Master,"+base, "CN=Data,"+base
	entries := []*ldap.Entry{
		object(masterDN, []string{"top", p.mapClass}, map[string][]string{p.mapName: {"auto.master"}}),
		object(dataDN, []string{"top", p.mapClass}, map[string][]string{p.mapName: {"auto.data"}}),
		object("CN=Reference,"+masterDN, []string{"top", p.entryClass}, map[string][]string{
			p.key: {"/srv"}, p.information: {"auto.data"}, "nisMapName": {"auto.master"},
		}),
	}
	for index := 0; index < count; index++ {
		entries = append(entries, object(fmt.Sprintf("CN=Record-%04d,%s", index, dataDN), []string{"top", p.entryClass},
			map[string][]string{p.key: {fmt.Sprintf("Key-%04d", index)}, p.information: {"-fstype=nfs4,rw Files.EXAMPLE.test:/exports/&"}, "nisMapName": {"auto.data"}}))
	}
	return root, entries
}

func schemaPolicy(schema, base string) config.EffectiveAutomountSync {
	return config.EffectiveAutomountSync{Enabled: true, Schema: schema, BaseDN: base, MasterMap: "auto.master"}
}

func attr(entry *ldap.Entry, name string) *ldap.EntryAttribute {
	for _, a := range entry.Attributes {
		if strings.EqualFold(a.Name, name) {
			return a
		}
	}
	return nil
}

func set(entry *ldap.Entry, name string, values ...string) {
	if a := attr(entry, name); a != nil {
		a.Values, a.ByteValues = values, nil
		return
	}
	entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: name, Values: values})
}

func drop(entry *ldap.Entry, name string) {
	entry.Attributes = slices.DeleteFunc(entry.Attributes, func(a *ldap.EntryAttribute) bool { return strings.EqualFold(a.Name, name) })
}

func TestSchemaProfilesPreserveSemanticValuesAndIgnoreRDNNames(t *testing.T) {
	for _, name := range []string{"rfc2307bis", "nis", "sun"} {
		t.Run(name, func(t *testing.T) {
			root, objects := hierarchy(name, fixtureBase, 2)
			for _, entry := range objects {
				for _, attribute := range entry.Attributes {
					attribute.Name = strings.ToUpper(attribute.Name)
					if attribute.Name == "OBJECTCLASS" {
						for index := range attribute.Values {
							attribute.Values[index] = strings.ToUpper(attribute.Values[index])
						}
						attribute.ByteValues = nil
					}
				}
			}
			snapshot, err := decodeSnapshot(schemaPolicy(name, fixtureBase), root, objects)
			if err != nil || len(snapshot.Maps) != 2 || snapshot.Maps[0].Name != "auto.data" ||
				snapshot.Maps[0].Entries[0].Key != "Key-0000" || snapshot.Maps[0].Entries[0].Information != "-fstype=nfs4,rw Files.EXAMPLE.test:/exports/&" ||
				snapshot.Maps[1].Name != "auto.master" || snapshot.Maps[1].Entries[0].Key != "/srv" {
				t.Fatalf("schema/name/case semantics lost: %+v, %v", snapshot, err)
			}
			if snapshot.Maps[0].Entries[0].DN != objects[3].DN || snapshot.Hash == ([32]byte{}) {
				t.Fatal("source provenance lost")
			}
			set(objects[3], profileInformation(name), "changed")
			if snapshot.Maps[0].Entries[0].Information != "-fstype=nfs4,rw Files.EXAMPLE.test:/exports/&" {
				t.Fatal("snapshot aliases incoming LDAP attributes")
			}
		})
	}
}

func profileInformation(schema string) string { p, _ := profile(schema); return p.information }

func TestSchemaMembershipUsesParsedDNAndStableCanonicalContent(t *testing.T) {
	base := `OU=Linux\,East+CN=Alias,OU=Automount,DC=example,DC=test`
	root, objects := hierarchy("rfc2307bis", base, 3)
	policy := schemaPolicy("rfc2307bis", base)
	first, err := decodeSnapshot(policy, root, objects)
	if err != nil {
		t.Fatal(err)
	}
	for _, object := range objects {
		object.DN = strings.ReplaceAll(object.DN, "OU=Linux\\,East+CN=Alias", "cn=alias+ou=linux\\2cEast")
		slices.Reverse(object.Attributes)
		set(object, "uSNChanged", "1234")
	}
	slices.Reverse(objects)
	second, err := decodeSnapshot(policy, root, objects)
	if err != nil || first.Hash != second.Hash {
		t.Fatal("DN equivalence, result order or nonsemantic USN changed content hash", err)
	}
	set(objects[0], "automountInformation", "different.example.test:/exports")
	third, err := decodeSnapshot(policy, root, objects)
	if err != nil || second.Hash == third.Hash {
		t.Fatal("semantic value edit missing from content hash", err)
	}
}

func TestSchemaRejectsIncompleteAmbiguousAndOutOfScopeObjects(t *testing.T) {
	tests := map[string]func(*ldap.Entry, *[]*ldap.Entry){
		"nil-object": func(_ *ldap.Entry, entries *[]*ldap.Entry) { (*entries)[3] = nil },
		"nil-attribute": func(_ *ldap.Entry, entries *[]*ldap.Entry) {
			(*entries)[3].Attributes = append((*entries)[3].Attributes, nil)
		},
		"missing-class": func(_ *ldap.Entry, entries *[]*ldap.Entry) { drop((*entries)[3], "objectClass") },
		"missing-guid":  func(_ *ldap.Entry, entries *[]*ldap.Entry) { drop((*entries)[3], "objectGUID") },
		"bad-guid":      func(_ *ldap.Entry, entries *[]*ldap.Entry) { set((*entries)[3], "objectGUID", "short") },
		"missing-usn":   func(_ *ldap.Entry, entries *[]*ldap.Entry) { drop((*entries)[3], "uSNChanged") },
		"bad-usn":       func(_ *ldap.Entry, entries *[]*ldap.Entry) { set((*entries)[3], "uSNChanged", "-1") },
		"overflow-usn":  func(_ *ldap.Entry, entries *[]*ldap.Entry) { set((*entries)[3], "uSNChanged", "18446744073709551616") },
		"missing-name":  func(_ *ldap.Entry, entries *[]*ldap.Entry) { drop((*entries)[0], "automountMapName") },
		"multiple-name": func(_ *ldap.Entry, entries *[]*ldap.Entry) {
			set((*entries)[0], "automountMapName", "auto.master", "other")
		},
		"duplicate-name": func(_ *ldap.Entry, entries *[]*ldap.Entry) { set((*entries)[1], "automountMapName", "auto.master") },
		"missing-key":    func(_ *ldap.Entry, entries *[]*ldap.Entry) { drop((*entries)[3], "automountKey") },
		"multiple-key":   func(_ *ldap.Entry, entries *[]*ldap.Entry) { set((*entries)[3], "automountKey", "one", "two") },
		"empty-key":      func(_ *ldap.Entry, entries *[]*ldap.Entry) { set((*entries)[3], "automountKey", "") },
		"missing-value":  func(_ *ldap.Entry, entries *[]*ldap.Entry) { drop((*entries)[3], "automountInformation") },
		"multiple-value": func(_ *ldap.Entry, entries *[]*ldap.Entry) { set((*entries)[3], "automountInformation", "one", "two") },
		"empty-value":    func(_ *ldap.Entry, entries *[]*ldap.Entry) { set((*entries)[3], "automountInformation", "") },
		"value-newline": func(_ *ldap.Entry, entries *[]*ldap.Entry) {
			set((*entries)[3], "automountInformation", "never-print-this\nvalue")
		},
		"value-nul": func(_ *ldap.Entry, entries *[]*ldap.Entry) {
			set((*entries)[3], "automountInformation", "bad\x00value")
		},
		"value-unicode": func(_ *ldap.Entry, entries *[]*ldap.Entry) { set((*entries)[3], "automountInformation", "host:/café") },
		"value-utf8":    func(_ *ldap.Entry, entries *[]*ldap.Entry) { set((*entries)[3], "automountInformation", "\xff") },
		"value-limit": func(_ *ldap.Entry, entries *[]*ldap.Entry) {
			set((*entries)[3], "automountInformation", strings.Repeat("x", MaxValueBytes+1))
		},
		"ranged": func(_ *ldap.Entry, entries *[]*ldap.Entry) {
			attr((*entries)[3], "automountInformation").Name += ";range=0-1"
		},
		"duplicate-attr": func(_ *ldap.Entry, entries *[]*ldap.Entry) {
			(*entries)[3].Attributes = append((*entries)[3].Attributes, &ldap.EntryAttribute{Name: "AUTOMOUNTKEY", Values: []string{"Key-0000"}})
		},
		"inconsistent-bytes": func(_ *ldap.Entry, entries *[]*ldap.Entry) {
			attr((*entries)[3], "automountKey").ByteValues = [][]byte{[]byte("different")}
		},
		"inconsistent-count": func(_ *ldap.Entry, entries *[]*ldap.Entry) {
			attr((*entries)[3], "automountKey").ByteValues = [][]byte{[]byte("one"), []byte("two")}
		},
		"duplicate-key": func(_ *ldap.Entry, entries *[]*ldap.Entry) { set((*entries)[4], "automountKey", "Key-0000") },
		"duplicate-dn":  func(_ *ldap.Entry, entries *[]*ldap.Entry) { (*entries)[4].DN = strings.ToLower((*entries)[3].DN) },
		"duplicate-guid": func(_ *ldap.Entry, entries *[]*ldap.Entry) {
			set((*entries)[4], "objectGUID", (*entries)[3].GetAttributeValue("objectGUID"))
		},
		"orphan": func(_ *ldap.Entry, entries *[]*ldap.Entry) { (*entries)[3].DN = "CN=Orphan," + fixtureBase },
		"non-immediate": func(_ *ldap.Entry, entries *[]*ldap.Entry) {
			(*entries)[3].DN = "CN=Child,OU=Intermediate," + (*entries)[1].DN
		},
		"outside": func(_ *ldap.Entry, entries *[]*ldap.Entry) { (*entries)[3].DN = "CN=Other,OU=Other,DC=example,DC=test" },
		"suffix-trap": func(_ *ldap.Entry, entries *[]*ldap.Entry) {
			(*entries)[3].DN = "CN=Other,OU=NotLinux,OU=Automount,DC=example,DC=test"
		},
		"bad-dn":      func(_ *ldap.Entry, entries *[]*ldap.Entry) { (*entries)[3].DN = "CN=broken,DC" },
		"bad-dn-type": func(_ *ldap.Entry, entries *[]*ldap.Entry) { (*entries)[3].DN = "bad!=broken,CN=Data," + fixtureBase },
		"mixed-class": func(_ *ldap.Entry, entries *[]*ldap.Entry) {
			set((*entries)[3], "objectClass", "automount", "nisObject")
		},
		"foreign-schema": func(_ *ldap.Entry, entries *[]*ldap.Entry) { set((*entries)[3], "objectClass", "nisObject") },
		"sun-shape": func(_ *ldap.Entry, entries *[]*ldap.Entry) {
			drop((*entries)[3], "automountKey")
			set((*entries)[3], "cn", "Key-0000")
		},
		"nested-map":     func(_ *ldap.Entry, entries *[]*ldap.Entry) { (*entries)[1].DN = "CN=Data," + (*entries)[0].DN },
		"missing-master": func(_ *ldap.Entry, entries *[]*ldap.Entry) { set((*entries)[0], "automountMapName", "auto.other") },
		"root-not-ou":    func(root *ldap.Entry, _ *[]*ldap.Entry) { set(root, "objectClass", "container") },
		"root-elsewhere": func(root *ldap.Entry, _ *[]*ldap.Entry) { root.DN = "OU=Other,DC=example,DC=test" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			root, entries := hierarchy("rfc2307bis", fixtureBase, 2)
			mutate(root, &entries)
			snapshot, err := decodeSnapshot(schemaPolicy("rfc2307bis", fixtureBase), root, entries)
			if snapshot != nil || err == nil || strings.Contains(err.Error(), "never-print-this") {
				t.Fatal("invalid object produced a snapshot or exposed a raw map value", err)
			}
		})
	}
}

func TestSchemaEmptyMasterMultipleDirectKeysAndUnreferencedMaps(t *testing.T) {
	root, entries := hierarchy("rfc2307bis", fixtureBase, 0)
	empty, err := decodeSnapshot(schemaPolicy("rfc2307bis", fixtureBase), root, entries[:1])
	if err != nil || len(empty.Maps) != 1 || len(empty.Maps[0].Entries) != 0 {
		t.Fatal("existing empty master rejected", err)
	}
	for _, key := range []string{"/-", "/-"} {
		index := len(entries)
		entries = append(entries, object(fmt.Sprintf("CN=Direct-%d,%s", index, entries[0].DN), []string{"automount"},
			map[string][]string{"automountKey": {key}, "automountInformation": {"auto.data"}}))
	}
	if snapshot, err := decodeSnapshot(schemaPolicy("rfc2307bis", fixtureBase), root, entries); err != nil || len(snapshot.Maps[1].Entries) != 3 {
		t.Fatal("valid multiple direct master keys rejected", err)
	}
	set(entries[len(entries)-1], "automountKey", "/srv")
	if snapshot, err := decodeSnapshot(schemaPolicy("rfc2307bis", fixtureBase), root, entries); snapshot != nil || err == nil {
		t.Fatal("duplicate indirect master key accepted", err)
	}
	root, entries = hierarchy("nis", fixtureBase, 1)
	set(entries[3], "nisMapName", "auto.other")
	if snapshot, err := decodeSnapshot(schemaPolicy("nis", fixtureBase), root, entries); snapshot != nil || err == nil {
		t.Fatal("flat/inconsistent NIS membership accepted", err)
	}
	root, entries = hierarchy("sun", fixtureBase, 1)
	set(entries[3], "cn", "café")
	if snapshot, err := decodeSnapshot(schemaPolicy("sun", fixtureBase), root, entries); snapshot == nil || err != nil {
		t.Fatal("Sun Directory String key treated as IA5", err)
	}
}

func TestSchemaResourceLimitsAndLiteralValues(t *testing.T) {
	root, entries := hierarchy("rfc2307bis", fixtureBase, 1)
	set(entries[3], "automountInformation", strings.Repeat("x", MaxValueBytes))
	if _, err := decodeSnapshot(schemaPolicy("rfc2307bis", fixtureBase), root, entries); err != nil {
		t.Fatal("exact map value byte bound rejected", err)
	}
	set(entries[3], "automountInformation", `-rw,option=\&\t host:/path/&`)
	snapshot, err := decodeSnapshot(schemaPolicy("rfc2307bis", fixtureBase), root, entries)
	if err != nil || snapshot.Maps[0].Entries[0].Information != `-rw,option=\&\t host:/path/&` {
		t.Fatal("LDAP values were LDIF/map decoded before parsing", err)
	}
	root, entries = hierarchy("rfc2307bis", fixtureBase, MaxObjects-3)
	if _, err := decodeSnapshot(schemaPolicy("rfc2307bis", fixtureBase), root, entries); err != nil {
		t.Fatal("exact object count bound rejected", err)
	}
	entries = append(entries, object("CN=Extra,CN=Data,"+fixtureBase, []string{"automount"},
		map[string][]string{"automountKey": {"extra"}, "automountInformation": {"host:/extra"}}))
	if snapshot, err := decodeSnapshot(schemaPolicy("rfc2307bis", fixtureBase), root, entries); snapshot != nil || !errors.Is(err, ErrLimit) {
		t.Fatal("object count limit produced partial success", err)
	}
	root, entries = hierarchy("rfc2307bis", fixtureBase, 520)
	for _, entry := range entries[3:] {
		set(entry, "automountInformation", strings.Repeat("x", MaxValueBytes))
	}
	if snapshot, err := decodeSnapshot(schemaPolicy("rfc2307bis", fixtureBase), root, entries); snapshot != nil || !errors.Is(err, ErrLimit) {
		t.Fatal("aggregate byte limit produced partial success", err)
	}
}
