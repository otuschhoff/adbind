package automount

import (
	"errors"
	"strings"
	"testing"
)

func TestSyntaxOffsetsReferToOriginalEscapedAndQuotedBytes(t *testing.T) {
	for _, input := range []string{`-label="a b",password=secret host:/a`, `-label=a\ b,password=secret host:/a`, `"-label=a b,password=secret" host:/a`} {
		_, err := ParseMount("CN=fixture", input)
		var syntax *syntaxError
		if !errors.As(err, &syntax) || syntax.offset != strings.Index(input, "password=") {
			t.Fatal("decoded offset incorrectly reported as original source offset", input, err)
		}
	}
	input := `"host:/quoted path/$USER"`
	record, err := ParseMount("CN=fixture", input)
	if err != nil {
		t.Fatal(err)
	}
	_, err = substitute(record.DN, record.Location, "team")
	var syntax *syntaxError
	if !errors.As(err, &syntax) || syntax.offset != strings.IndexByte(input, '$') {
		t.Fatal("location offset lost quoting provenance", err)
	}
	tokens, err := Lex("CN=fixture", `"a\&b"`)
	if err != nil {
		t.Fatal(err)
	}
	if tokens[0].offset(1) != 3 || tokens[0].offset(len(tokens[0].Text)) != tokens[0].End {
		t.Fatal("escaped/end token offsets wrong", tokens[0])
	}
}
