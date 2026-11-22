package join

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/gokrb5/v8/crypto"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

func TestRemoveCandidatePreservesPrimaryError(t *testing.T) {
	t.Parallel()

	primary := errors.New("primary operation failed")
	path := filepath.Join(t.TempDir(), "candidate")
	var err error
	removeCandidate(path, &err)
	if err != nil {
		t.Fatalf("absent candidate reported a cleanup error: %v", err)
	}

	if mkdirErr := os.Mkdir(path, 0o700); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	if writeErr := os.WriteFile(filepath.Join(path, "retained"), nil, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	err = primary
	removeCandidate(path, &err)
	var cause *os.PathError
	if !errors.Is(err, primary) || !errors.As(err, &cause) || cause.Path != path {
		t.Fatalf("want primary error and typed candidate removal error, got %v", err)
	}
}

func testComputerEntry() *ldap.Entry {
	sid := []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 5, 0, 0, 0, 7, 0, 0, 0, 6, 0, 0, 0, 232, 3, 0, 0}
	guid := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	return ldap.NewEntry("CN=HOST1,CN=Computers,DC=example,DC=com", map[string][]string{
		"objectClass": {"top", "computer"}, "sAMAccountName": {"HOST1$"},
		"objectSid": {string(sid)}, "objectGUID": {string(guid)},
		"dNSHostName": {"host1.example.com"}, "userAccountControl": {"69632"},
		"servicePrincipalName": {"HTTP/host1.example.com"}, "msDS-KeyVersionNumber": {"263"},
	})
}

type testComputerDirectory struct {
	entry      *ldap.Entry
	search     func(*ldap.SearchRequest) (*ldap.SearchResult, error)
	adds       []*ldap.AddRequest
	modifies   []*ldap.ModifyRequest
	searches   []*ldap.SearchRequest
	writeError error
}

func (d *testComputerDirectory) Search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	d.searches = append(d.searches, request)
	if d.search != nil {
		return d.search(request)
	}
	if strings.Contains(request.Filter, "servicePrincipalName=") {
		return &ldap.SearchResult{}, nil
	}
	result := &ldap.SearchResult{}
	if d.entry != nil {
		result.Entries = []*ldap.Entry{d.entry}
	}
	return result, nil
}

func (d *testComputerDirectory) Add(request *ldap.AddRequest) error {
	d.adds = append(d.adds, request)
	if d.writeError == nil {
		d.entry = testComputerEntry()
		d.entry.DN = request.DN
		for _, attribute := range request.Attributes {
			if attribute.Type == "description" {
				d.entry.Attributes = append(d.entry.Attributes, &ldap.EntryAttribute{
					Name:   attribute.Type,
					Values: append([]string(nil), attribute.Vals...),
				})
			}
		}
	}
	return d.writeError
}

func (d *testComputerDirectory) Modify(request *ldap.ModifyRequest) error {
	d.modifies = append(d.modifies, request)
	return d.writeError
}

func TestComputerLookupRefusesAmbiguityForeignClassAndMissingIdentity(t *testing.T) {
	for _, kind := range []string{"duplicate", "referral", "user", "missingSID", "missingGUID", "missingUAC", "mismatchedAccount"} {
		t.Run(kind, func(t *testing.T) {
			entry := testComputerEntry()
			result := &ldap.SearchResult{Entries: []*ldap.Entry{entry}}
			switch kind {
			case "duplicate":
				result.Entries = append(result.Entries, testComputerEntry())
			case "referral":
				result.Referrals = []string{"ldap://other.example.com"}
			default:
				attr := map[string]string{
					"user": "objectClass", "missingSID": "objectSid", "missingGUID": "objectGUID",
					"missingUAC": "userAccountControl", "mismatchedAccount": "sAMAccountName",
				}[kind]
				for _, attribute := range entry.Attributes {
					if strings.EqualFold(attribute.Name, attr) {
						attribute.Values, attribute.ByteValues = []string{"wrong"}, [][]byte{[]byte("wrong")}
					}
				}
			}
			directory := &testComputerDirectory{search: func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return result, nil }}
			if _, err := findExistingComputer(directory, "DC=example,DC=com", "HOST1$"); err == nil {
				t.Fatal("foreign/ambiguous/malformed computer was adopted")
			}
			request := directory.searches[0]
			if request.SizeLimit != 2 || request.TimeLimit != 5 {
				t.Fatal("account uniqueness lookup was unbounded")
			}
		})
	}
	directory := &testComputerDirectory{}
	if _, err := findExistingComputer(directory, "DC=example,DC=com", "a*)(objectClass=*)"); err != nil {
		t.Fatal(err)
	}
	if directory.searches[0].Filter != "(sAMAccountName=a\\2a\\29\\28objectClass=\\2a\\29)" {
		t.Fatal("account filter was not escaped", directory.searches[0].Filter)
	}
}

func TestComputerOwnershipAndSPNCollisionRefuseBeforeMutation(t *testing.T) {
	options := &resolvedOptions{
		ComputerShort: "host1", ComputerAccount: "HOST1$", ComputerPrincipal: "HOST1$@EXAMPLE.COM",
		ComputerOU: "CN=Computers", FQDN: "host1.example.com", HostSPNs: []string{"host/host1.example.com"},
	}
	directory := &testComputerDirectory{entry: testComputerEntry()}
	if _, err := ensureComputerAccount(directory, "DC=example,DC=com", options, "EXAMPLE"); err == nil || len(directory.modifies) != 0 {
		t.Fatal("unproven same-name object was reset")
	}
	options.ownedObject = testComputerEntry()
	directory.search = func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		entry := directory.entry
		if strings.Contains(request.Filter, "servicePrincipalName=") {
			entry = testComputerEntry()
			entry.DN = "CN=FOREIGN,CN=Computers,DC=example,DC=com"
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
	}
	if _, err := ensureComputerAccount(directory, "DC=example,DC=com", options, "EXAMPLE"); err == nil ||
		len(directory.adds) != 0 || len(directory.modifies) != 0 {
		t.Fatal("foreign SPN assignment was changed before collision refusal")
	}
	options.ownedObject = testComputerEntry()
	options.ownedObject.DN = "CN=OTHER,CN=Computers,DC=example,DC=com"
	if _, err := ensureComputerAccount(directory, "DC=example,DC=com", options, "EXAMPLE"); err == nil {
		t.Fatal("different proven object authorized a same-name reset")
	}
	directory.search = func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		return &ldap.SearchResult{Entries: []*ldap.Entry{nil}}, nil
	}
	if err := refuseForeignSPNs(directory, "DC=example,DC=com", testComputerEntry(), options.HostSPNs); err == nil {
		t.Fatal("missing SPN ownership entry authorized mutation")
	}
}

func TestComputerCreateAndOwnedRejoinPreserveSPNsAndFlags(t *testing.T) {
	for _, create := range []bool{false, true} {
		directory := &testComputerDirectory{}
		options := &resolvedOptions{
			ComputerShort: "host1", ComputerAccount: "HOST1$", ComputerPrincipal: "HOST1$@EXAMPLE.COM",
			ComputerOU: "CN=Computers", FQDN: "host1.example.com", HostSPNs: []string{"host/host1.example.com"},
		}
		if !create {
			directory.entry, options.ownedObject = testComputerEntry(), testComputerEntry()
		}
		dn, err := ensureComputerAccount(directory, "DC=example,DC=com", options, "EXAMPLE")
		if err != nil || dn != testComputerEntry().DN || options.ownedObject == nil || len(directory.modifies) != 1 {
			t.Fatal("new/owned account was not uniquely confirmed", err)
		}
		request := directory.modifies[0]
		if !strings.HasPrefix(request.DN, "<GUID=") {
			t.Fatal("write is vulnerable to same-DN object replacement")
		}
		for _, change := range request.Changes {
			switch change.Modification.Type {
			case "servicePrincipalName":
				if change.Operation != ldap.AddAttribute || strings.Contains(strings.Join(change.Modification.Vals, ","), "HTTP/host1.example.com") {
					t.Fatal("existing SPNs were replaced instead of adding only missing values")
				}
			case "userAccountControl":
				if change.Modification.Vals[0] != "69632" {
					t.Fatal("unrelated workstation flags were discarded")
				}
			}
		}
	}
	directory := &testComputerDirectory{writeError: ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("delegation denied"))}
	if _, err := ensureComputerAccount(directory, "DC=example,DC=com", &resolvedOptions{ComputerShort: "host1", ComputerAccount: "HOST1$"}, "EXAMPLE"); err == nil {
		t.Fatal("insufficient delegation became success")
	}
}

func TestComputerContainersRequireVerifiedDomainAndValidDN(t *testing.T) {
	for _, container := range []string{"CN=Computers", `OU=Lab\, Computers`, "OU=Lab,DC=example,DC=com"} {
		if _, err := validatedComputerDN("HOST-1", container, "DC=example,DC=com"); err != nil {
			t.Fatal(container, err)
		}
	}
	for _, container := range []string{"bad", "OU=", "OU=Lab,DC=other,DC=com", "DC=example,DC=com", "OU=A+CN=B"} {
		if _, err := validatedComputerDN("HOST-1", container, "DC=example,DC=com"); err == nil {
			t.Fatal("invalid/foreign container accepted", container)
		}
	}
}

func TestMachineKeysUseOneADHostSaltForEveryAlias(t *testing.T) {
	options := &resolvedOptions{
		Realm: "EXAMPLE.COM", FQDN: "physical-host.example.com", ComputerPassword: " \t" + strings.Repeat("x", 15) + " \t ",
		KeytabPath:       filepath.Join(t.TempDir(), "missing.keytab"),
		KeytabPrincipals: buildKeytabPrincipals("alt", "physical-host.example.com"),
	}
	body, err := buildMergedKeytab(options, 263)
	if err != nil {
		t.Fatal(err)
	}
	kt := keytab.New()
	if err := kt.Unmarshal(body); err != nil {
		t.Fatal(err)
	}
	for _, entry := range kt.Entries {
		etype, err := crypto.GetEtype(entry.Key.KeyType)
		if err != nil {
			t.Fatal(err)
		}
		expected, err := etype.StringToKey(options.ComputerPassword, "EXAMPLE.COMhostphysical-host.example.com", etype.GetDefaultStringToKeyParams())
		if err != nil || !bytes.Equal(expected, entry.Key.KeyValue) || entry.KVNO != 263 {
			t.Fatal("account/service alias salt or KVNO differs from AD machine key")
		}
	}
	for _, value := range []string{"", "0", "-1", "4294967296", "invalid"} {
		directory := &testComputerDirectory{search: func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=HOST1", map[string][]string{"msDS-KeyVersionNumber": {value}})}}, nil
		}}
		if _, err := readComputerKVNO(directory, "CN=HOST1"); err == nil {
			t.Fatal("missing/invalid KVNO was assumed", value)
		}
	}
}

func TestMachinePasswordRejectsBiasedTailAndRandomFailure(t *testing.T) {
	previous := randomReader
	t.Cleanup(func() { randomReader = previous })
	randomReader = bytes.NewReader([]byte{255, 254, 253, 0, 65, 130})
	password, err := generateMachinePassword(3)
	if err != nil || password != "aaa" {
		t.Fatal("biased tail was not rejected", password, err)
	}
	randomReader = bytes.NewReader(nil)
	if _, err := generateMachinePassword(3); err == nil {
		t.Fatal("random failure became a password")
	}
}

func TestSPNPreflightPreservesUnrelatedActiveKeys(t *testing.T) {
	root := openJoinFixtureRoot(t, t.TempDir())
	if err := root.Chmod(".", 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root.Name(), "machine.keytab")
	options := &resolvedOptions{
		Realm: "EXAMPLE.COM", FQDN: "physical.example.com", ComputerPassword: "fixture",
		KeytabPath: path, KeytabPrincipals: buildKeytabPrincipals("alt", "physical.example.com"),
	}
	body, err := buildMergedKeytab(options, 263)
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := root.WriteFile("machine.keytab", body, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	resolved := &joinedHostConfig{Realm: "EXAMPLE.COM", ComputerAccount: "ALT$", KeytabPath: path}
	candidate, changed, err := prepareSPNKeytab(resolved, "HTTP/physical.example.com", true)
	if candidate != "" {
		defer func() {
			if removeErr := os.Remove(candidate); removeErr != nil {
				t.Error(removeErr)
			}
		}()
	}
	if assertWindowsSPNRefusal(t, path, body, changed || candidate != "", err) {
		return
	}
	if err != nil || !changed {
		t.Fatal(err)
	}
	active, err := root.ReadFile("machine.keytab")
	if err != nil || !bytes.Equal(active, body) {
		t.Fatal("SPN preflight modified the active keytab", err)
	}
	kt, err := loadExistingKeytab(candidate)
	if err != nil {
		t.Fatal(err)
	}
	values := collectMachineSPNPrincipals(kt, "EXAMPLE.COM", "ALT$")
	if !strings.Contains(strings.Join(values, ","), "HTTP/physical.example.com@EXAMPLE.COM") {
		t.Fatal("owned SPN was not selected", values)
	}
	for _, spn := range []string{"HOST$", "HTTP/physical.example.com@OTHER.REALM", "HTTP/a b"} {
		if _, err := validatedSPN(spn, "EXAMPLE.COM"); err == nil {
			t.Fatal("invalid/cross-realm SPN accepted", spn)
		}
	}
}
