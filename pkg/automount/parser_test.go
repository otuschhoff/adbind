package automount

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSunLexerQuotesEscapesAndOffsets(t *testing.T) {
	const input = `  ab" c"'d'\ e \& & "a\,b" 'x\"y'`
	tokens, err := Lex("CN=fixture", input)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ab cd e", "&", "&", "a,b", `x"y`}
	for i, token := range tokens {
		if token.Text != want[i] || token.Start < 0 || token.End > len(input) || len(token.Escaped) != len(token.Text) || len(token.Quotes) != len(token.Text) {
			t.Fatal(tokens)
		}
	}
	if len(tokens) != len(want) || !tokens[0].Quoted || !tokens[1].Escaped[0] || tokens[2].Escaped[0] || !tokens[3].Escaped[1] {
		t.Fatal("escape/quote provenance lost", tokens)
	}
	value, err := substitute("CN=fixture", tokens[1], "team")
	if err != nil || value != "&" {
		t.Fatal("escaped ampersand substituted", value, err)
	}
	value, err = substitute("CN=fixture", tokens[2], "/mnt/archive")
	if err != nil || value != "/mnt/archive" {
		t.Fatal("direct key substituted assembled target", value, err)
	}
}

func TestSunOrderedOptionsAndMasterTimeout(t *testing.T) {
	record, err := ParseMaster("CN=fixture", `auto.data -fstype=nfs4,ro rw,nosuid --timeout=0 --timeout=86400`)
	if err != nil || record.IdleTimeout == nil || *record.IdleTimeout != 24*time.Hour ||
		!reflect.DeepEqual(record.Options, []Option{{"fstype", "nfs4", true}, {"ro", "", false}, {"rw", "", false}, {"nosuid", "", false}}) {
		t.Fatal(record, err)
	}
	mount, err := ParseMount("CN=fixture", `-context=a\,b,tag=literal\=value,label=\$literal host:/\&/&`)
	if err != nil || !reflect.DeepEqual(mount.Options, []Option{{"context", "a,b", true}, {"tag", "literal=value", true}, {"label", "$literal", true}}) {
		t.Fatal("escaped option delimiters were split or evaluated", mount, err)
	}
	value, err := substitute("CN=fixture", mount.Location, "Key")
	if err != nil || value != "host:/&/Key" {
		t.Fatal(value, err)
	}
	for _, input := range []string{`-context="a,b",ro host:/a`, `-context='a,b',ro host:/a`} {
		record, err := ParseMount("CN=fixture", input)
		if err != nil || !reflect.DeepEqual(record.Options, []Option{{"context", "a,b", true}, {"ro", "", false}}) {
			t.Fatal("quoted value comma was treated as an option delimiter", record, err)
		}
	}
	if record, err := ParseMount("CN=fixture", `"-rw,nosuid" host:/a`); err != nil || len(record.Options) != 2 {
		t.Fatal("whole-field quoting changed option-list semantics", record, err)
	}
}

func TestSunParserRejectsMalformedAndUnsupportedRecords(t *testing.T) {
	for _, input := range []string{"", " \t", `"unterminated`, "'unterminated", `host:/dangling\`, "host:/a\n", "host:/a\r", "host:\x00", "\xff", `""`, "-rw", "-rw,,ro host:/a", "-rw, host:/a", "-port= host:/a", "-rw=1 host:/a", "-=x host:/a"} {
		if value, err := ParseMount("CN=fixture", input); value != nil || !errors.Is(err, ErrSyntax) {
			t.Fatal("malformed input accepted or miscategorized", input, err)
		}
	}
	for _, input := range []string{"-browse host:/a", "-nobrowse host:/a", "-strict host:/a", "-ghost host:/a", "-nobind host:/a", "-Dfoo=bar host:/a", "-fstype=auto host:/a", "-fstype=tmpfs tmpfs", "-rbind :/a", "-user host:/a", "-users host:/a", "-auto host:/a", "-noauto host:/a", "-nofail host:/a", "-x-systemd.requires=foo host:/a", "-x-mount.mkdir host:/a", "-use-weight-only host:/a", "-helper=evil host:/a", "-bg host:/a", "host:/a host2:/b", "/offset host:/a", "host:/a # comment"} {
		if value, err := ParseMount("CN=fixture", input); value != nil || !errors.Is(err, ErrUnsupported) {
			t.Fatal("unsupported input accepted or miscategorized", input, err)
		}
	}
	for _, name := range []string{"password", "passwd", "pass", "pwd", "password2", "passwd2", "pass2"} {
		input := "-" + name + "=never-expose-secret ://server/share"
		if _, err := ParseMount("CN=fixture", input); !errors.Is(err, ErrPolicy) || strings.Contains(err.Error(), "never-expose-secret") {
			t.Fatal("password accepted or exposed", err)
		}
	}
	for _, input := range []string{"auto.data --timeout=-1", "auto.data --timeout=1s", "auto.data --timeout=", "auto.data --timeout=1.5"} {
		if _, err := ParseMaster("CN=fixture", input); !errors.Is(err, ErrSyntax) {
			t.Fatal(input, err)
		}
	}
	for _, input := range []string{"auto.data --timeout=86401", "auto.data --timeout=9999999999999999999999999999999999"} {
		if _, err := ParseMaster("CN=fixture", input); !errors.Is(err, ErrPolicy) {
			t.Fatal(input, err)
		}
	}
	for _, input := range []string{"auto.data --browse", "auto.data -Dfoo=bar", "auto.data --random"} {
		if _, err := ParseMaster("CN=fixture", input); !errors.Is(err, ErrUnsupported) {
			t.Fatal(input, err)
		}
	}
}

func TestSunParserResourceBounds(t *testing.T) {
	for _, input := range []string{strings.Repeat("a", MaxValueBytes+1), strings.Repeat("a ", maxTokens+1), "-" + strings.Repeat("rw,", maxOptions) + "ro host:/a"} {
		if _, err := ParseMount("CN=fixture", input); !errors.Is(err, ErrLimit) {
			t.Fatal("parser bound not enforced", err)
		}
	}
	if _, err := ParseMaster("CN=fixture", "auto.data "+strings.Repeat("rw ", maxOptions+1)); !errors.Is(err, ErrLimit) {
		t.Fatal("aggregate master options unbounded", err)
	}
	if _, err := Lex("CN=fixture", strings.Repeat("a", MaxValueBytes)); err != nil {
		t.Fatal("exact value bound rejected", err)
	}
}

func FuzzSunRecords(f *testing.F) {
	for _, value := range []string{`auto.data -rw --timeout=300`, `-fstype=nfs4,context=a\,b host:/\&/&`, `"ldap:CN=Map\\,East,OU=Maps,DC=example,DC=test"`, `-fstype=cifs ://server/share`, "-password=secret host:/a", "", "'"} {
		f.Add(value)
	}
	f.Fuzz(func(t *testing.T, value string) {
		tokens, err := Lex("CN=fuzz", value)
		if err == nil {
			if len(tokens) > maxTokens {
				t.Fatal("unbounded tokens")
			}
			for _, token := range tokens {
				if len(token.Text) != len(token.Escaped) || len(token.Text) != len(token.Quotes) || token.Start < 0 || token.End > len(value) || token.Start >= token.End {
					t.Fatal("invalid provenance")
				}
			}
		}
		_, _ = ParseMaster("CN=fuzz", value)
		_, _ = ParseMount("CN=fuzz", value)
	})
}
