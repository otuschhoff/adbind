package sshkeys

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func testKey(t *testing.T, seed byte) ([]byte, string) {
	t.Helper()
	public := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)).Public()
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return key.Marshal(), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func TestPublicKeysParsingDetachmentAndCanonicalOrder(t *testing.T) {
	key, text := testKey(t, 1)
	other, _ := testKey(t, 2)
	got, err := Parse(text + " public comment")
	if err != nil || !bytes.Equal(got, key) {
		t.Fatal(got, err)
	}
	records := []Record{{Name: "Bob", Aliases: []string{"z-alias", "a-alias"}, Keys: [][]byte{key, other}}, {Name: "alice"}}
	valid, err := Validate(records)
	if err != nil || valid[0].Name != "alice" || valid[1].Aliases[0] != "a-alias" || bytes.Compare(valid[1].Keys[0], valid[1].Keys[1]) >= 0 {
		t.Fatal(valid, err)
	}
	records[0].Aliases[0] = "changed"
	key[0] ^= 1
	if valid[1].Aliases[1] != "z-alias" || bytes.Equal(valid[1].Keys[0], key) || bytes.Equal(valid[1].Keys[1], key) {
		t.Fatal("projection aliases source memory")
	}
}

func TestPublicKeysRejectOptionsPrivateMalformedAndDuplicates(t *testing.T) {
	key, text := testKey(t, 1)
	for _, value := range []string{
		"", "-----BEGIN OPENSSH PRIVATE KEY-----", text + "\n", text + "\n" + text, `from="192.0.2.1" ` + text, "restrict " + text,
		"ssh-rsa " + strings.Fields(text)[1], "ssh-ed25519 !!!!", "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append(key, 0)), text + "\x00",
	} {
		if value, err := Parse(value); value != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("unsafe textual key accepted", err)
		}
	}
	for _, records := range [][]Record{
		{{Name: ""}},
		{{Name: "a b"}},
		{{Name: "alice", Aliases: []string{"ALICE"}}},
		{{Name: "alice"}, {Name: "ALICE"}},
		{{Name: "alice", Aliases: []string{"bob"}}, {Name: "bob"}},
		{{Name: "s"}, {Name: "\u017f"}},
		{{Name: "\u03c3", Aliases: []string{"\u03c2"}}},
		{{Name: "alice", Keys: [][]byte{nil}}},
		{{Name: "alice", Keys: [][]byte{append(bytes.Clone(key), 0)}}},
		{{Name: "alice", Keys: [][]byte{key, key}}},
		{{Name: "alice", Keys: [][]byte{[]byte("private key")}}},
	} {
		if value, err := Validate(records); value != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("unsafe DTO accepted", err)
		}
	}
	for _, name := range []string{"*.example.test", "!host", "|1|hashed", "[host]:22", "host,other", "-host", "host..test", "fe80::1%eth0", "host\nkey"} {
		if _, err := ValidateHosts([]Record{{Name: name}}); !errors.Is(err, ErrInvalid) {
			t.Fatal("host pattern accepted", name, err)
		}
	}
	for _, name := range []string{"HOST.example.test", "host_alias", "192.0.2.1", "2001:db8::1", "host.example.test."} {
		if _, err := ValidateHosts([]Record{{Name: name}}); err != nil {
			t.Fatal(name, err)
		}
	}
}

func TestPublicKeyProjectionExactBounds(t *testing.T) {
	key, _ := testKey(t, 1)
	for _, n := range []int{MaxRecords, MaxRecords + 1} {
		records := make([]Record, n)
		for i := range records {
			records[i].Name = fmt.Sprintf("user-%d", i)
		}
		_, err := Validate(records)
		if (err == nil) != (n == MaxRecords) {
			t.Fatal("record threshold", n, err)
		}
	}
	for _, value := range []struct {
		record Record
		want   error
	}{
		{Record{Name: strings.Repeat("a", MaxName)}, nil},
		{Record{Name: strings.Repeat("a", MaxName+1)}, ErrInvalid},
		{Record{Name: "a", Aliases: make([]string, MaxKeys+1)}, ErrTooLarge},
		{Record{Name: "a", Keys: make([][]byte, MaxKeys+1)}, ErrTooLarge},
		{Record{Name: "a", Keys: [][]byte{make([]byte, MaxKeyBytes+1)}}, ErrTooLarge},
		{Record{Name: "a", Keys: [][]byte{key}}, nil},
	} {
		_, err := Validate([]Record{value.record})
		if !errors.Is(err, value.want) {
			t.Fatal("projection bound", err, value.want)
		}
	}
	if _, err := Parse(strings.Repeat("x", MaxTextBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	for _, prefix := range []int{925, 926} {
		records := make([]Record, 512)
		for i := range records {
			records[i].Name = strings.Repeat("x", prefix) + fmt.Sprintf("%03d", i)
		}
		_, err := Validate(records)
		if (err == nil) != (prefix == 925) || err != nil && !errors.Is(err, ErrTooLarge) {
			t.Fatal("exact aggregate projection cap", prefix, err)
		}
	}
}

func FuzzPublicKeyText(f *testing.F) {
	key, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32)).Public())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))))
	f.Add("ssh-ed25519 invalid")
	f.Add(`command="restricted" ssh-rsa AAAA`)
	f.Fuzz(func(t *testing.T, text string) {
		data, err := Parse(text)
		if err == nil {
			if _, err := Validate([]Record{{Name: "test", Keys: [][]byte{data}}}); err != nil {
				t.Fatal("parser produced invalid public DTO", err)
			}
		}
	})
}

func TestValidHostZeroAllocAndProjectRecordNilGuard(t *testing.T) {
	if allocs := testing.AllocsPerRun(50, func() {
		if !ValidHost("web01.corp.example.com") {
			t.Fatal("expected valid host")
		}
	}); allocs != 0 {
		t.Fatalf("ValidHost allocated %v times, want 0", allocs)
	}
	if !ValidHost("192.0.2.10") || !ValidHost("2001:db8::1") || ValidHost("fe80::1%eth0") {
		t.Fatal("unexpected ValidHost IP handling")
	}
	if _, err := projectRecord(nil, "sAMAccountName", false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("projectRecord(nil) = %v, want ErrInvalid", err)
	}
}
