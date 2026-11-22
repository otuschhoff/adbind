package servicelog

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func TestClassicApplicationInsertionShape(t *testing.T) {
	record, err := logging.EncodeEvent(testEvent(`message <with> "escaping" & unicode λ`))
	if err != nil {
		t.Fatal(err)
	}
	var escaped bytes.Buffer
	if escapeErr := xml.EscapeText(&escaped, []byte(record.Line)); escapeErr != nil {
		t.Fatal(escapeErr)
	}
	data := fmt.Sprintf(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="adbind-demo"/><EventID Qualifiers="0">1000</EventID></System><EventData><Data>%s</Data></EventData></Event>`, escaped.String())
	got, err := decodeEventXML([]byte(data), "adbind-demo")
	if err != nil || got != record.Event {
		t.Fatalf("classic insertion: %+v %v", got, err)
	}
	for _, invalid := range []string{
		"<Event>",
		strings.Replace(data, `Name="adbind-demo"`, `Name="unrelated"`, 1),
		strings.Replace(data, ">1000</EventID>", ">1001</EventID>", 1),
		strings.Replace(data, "</EventData>", "<Data>extra</Data></EventData>", 1),
	} {
		if _, err := decodeEventXML([]byte(invalid), "adbind-demo"); !errors.Is(err, ErrCorrupt) {
			t.Fatal(err)
		}
	}
}
