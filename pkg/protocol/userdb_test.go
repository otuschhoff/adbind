package protocol

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestUserDBFramingFlagsAndPersistentMessages(t *testing.T) {
	profile, err := UserDBProfileByID("fedora44-amd64")
	if err != nil {
		t.Fatal(err)
	}
	first := `{"method":"io.systemd.UserDatabase.GetUserRecord","parameters":{"uid":20001,"service":"io.adbind.UserDatabase"}}`
	second := `{"method":"io.systemd.UserDatabase.GetMemberships","parameters":{"service":"io.adbind.UserDatabase"},"more":true}`
	reader := bufio.NewReaderSize(strings.NewReader(first+"\x00"+second+"\x00"), 16)
	request, err := profile.ReadRequest(reader)
	if err != nil || request.Method != UserDBInterface+".GetUserRecord" || string(request.Parameters["uid"]) != "20001" {
		t.Fatal(request, err)
	}
	request.Clear()
	if request.Method != "" || request.Parameters != nil {
		t.Fatal("request retained content")
	}
	request, err = profile.ReadRequest(reader)
	if err != nil || !request.More || request.Oneway {
		t.Fatal(request, err)
	}
	if _, err := profile.ReadRequest(reader); !errors.Is(err, io.EOF) {
		t.Fatal("clean EOF was not preserved", err)
	}
	for _, body := range []string{
		`null`, `[]`, `{}`, `{"method":null}`, `{"method":1}`, `{"method":""}`,
		`{"method":"x","more":null}`, `{"method":"x","more":1}`,
		`{"method":"x","more":true,"oneway":true}`, `{"method":"x","oneway":"true"}`,
		`{"method":"x","upgrade":true}`, `{"method":"x","parameters":[]}`,
		`{"method":"x","parameters":null}`, `{"method":"x","method":"y"}`,
		`{"method":"x","parameters":{"uid":1,"uid":2}}`,
		`{"method":"\ud800"}`, `{"method":"x","parameters":{"userName":"\udfff"}}`,
		`{"method":"\ud800\u0041"}`,
		`{"method":"x"} {}`, "{\"method\":\"x\xff\"}",
		strings.Repeat(" ", UserDBMaxRequest+1),
	} {
		if request, err := ParseUserDBRequest([]byte(body)); err == nil || request != nil {
			t.Fatal("malformed frame accepted", body, request, err)
		}
		for _, body := range []string{`{"method":"\ud83d\ude00"}`, `{"method":"x","parameters":{"userName":"\\ud800"}}`} {
			if _, err := ParseUserDBRequest([]byte(body)); err != nil {
				t.Fatal("valid Unicode or literal escape rejected", body, err)
			}
		}
	}
	if _, err := profile.ReadRequest(bufio.NewReader(strings.NewReader(first))); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("truncated frame became clean EOF", err)
	}
	if _, err := profile.ReadRequest(bufio.NewReader(strings.NewReader(strings.Repeat("x", UserDBMaxRequest+1)))); err == nil {
		t.Fatal("oversized frame accepted")
	}
	for _, profile := range UserDBProfiles() {
		if profile.ClientABI() == "" || profile.Version() == "" {
			t.Fatal("unfrozen profile", profile)
		}
	}
	if _, err := UserDBProfileByID("auto"); err == nil {
		t.Fatal("guessed profile accepted")
	}
	for _, service := range []string{UserDBService, "io.adbind.Other2"} {
		if !UserDBValidService(service) {
			t.Fatal(service)
		}
	}
	for _, service := range []string{"", "io.systemd.Multiplexer", "io.adbind.", "io.adbind.2bad", "io.adbind.a/b", "io.adbind.a-b"} {
		if UserDBValidService(service) {
			t.Fatal("unowned or malformed provider accepted", service)
		}
	}
}

func FuzzUserDBRequest(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte(`{"method":"io.systemd.UserDatabase.GetUserRecord","parameters":{"service":"io.adbind.UserDatabase","userName":"alice@example.test"}}`),
		[]byte(`{"method":"io.systemd.UserDatabase.GetMemberships","parameters":{},"more":true}`),
		[]byte(`{"method":"x","parameters":{"service":null},"oneway":true}`),
		{0, 255},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		profile := UserDBProfiles()[0]
		request, err := profile.ReadRequest(bufio.NewReader(bytes.NewReader(append(bytes.Clone(body), 0))))
		if err == nil {
			if request == nil || request.Method == "" || request.More && request.Oneway {
				t.Fatal("invalid decoded request")
			}
			request.Clear()
		}
	})
}

type wrappedEOFReader struct {
	err error
}

func (r wrappedEOFReader) Read([]byte) (int, error) {
	return 0, r.err
}

func TestProtocolWrappedEOFSentinelsAndUnicodeZeroAlloc(t *testing.T) {
	wrappedEOF := fmt.Errorf("transport closed: %w", io.EOF)
	wrappedUnexpected := fmt.Errorf("short frame: %w", io.ErrUnexpectedEOF)

	sssdProfile := SSSDProfiles()[0]
	nslcdProfile := NSLCDProfiles()[0]
	winbindProfile := NativeWinbindProfiles()[0]
	userDBProfile := UserDBProfiles()[0]

	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"eof", wrappedEOF, io.EOF},
		{"unexpected_eof", wrappedUnexpected, io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := sssdProfile.ReadRequest(wrappedEOFReader{err: tc.err}); !errors.Is(err, tc.want) {
				t.Fatalf("SSSD ReadRequest(%s) = %v, want %v", tc.name, err, tc.want)
			}
			if _, err := nslcdProfile.ReadRequest(wrappedEOFReader{err: tc.err}); !errors.Is(err, tc.want) {
				t.Fatalf("NSLCD ReadRequest(%s) = %v, want %v", tc.name, err, tc.want)
			}
			if _, err := winbindProfile.ReadRequest(wrappedEOFReader{err: tc.err}); !errors.Is(err, tc.want) {
				t.Fatalf("NativeWinbind ReadRequest(%s) = %v, want %v", tc.name, err, tc.want)
			}
			if _, err := userDBProfile.ReadRequest(bufio.NewReader(wrappedEOFReader{err: tc.err})); !errors.Is(err, tc.want) {
				t.Fatalf("UserDB ReadRequest(%s) = %v, want %v", tc.name, err, tc.want)
			}
		})
	}

	validCases := [][]byte{
		[]byte(`{"userName":"alice\u0040example.test"}`),
		[]byte(`{"userName":"emoji\uD83D\uDE00"}`),
		[]byte(`{"userName":"lower\ud83d\ude00"}`),
	}
	for _, input := range validCases {
		if !userDBUnicode(input) {
			t.Fatalf("userDBUnicode rejected valid input %q", input)
		}
	}
	invalidCases := [][]byte{
		[]byte(`{"userName":"\uD83D"}`),       // lone high surrogate
		[]byte(`{"userName":"\uDE00"}`),       // lone low surrogate
		[]byte(`{"userName":"\uD83D\u0041"}`), // high surrogate + non-low
		[]byte(`{"userName":"\u123"}`),        // truncated escape
		[]byte(`{"userName":"\u123G"}`),       // non-hex escape
		[]byte(`{"userName":"\u1234\`),        // trailing backslash
	}
	for _, input := range invalidCases {
		if userDBUnicode(input) {
			t.Fatalf("userDBUnicode accepted invalid input %q", input)
		}
	}

	sample := []byte(`{"userName":"alice\u0040example.test\uD83D\uDE00"}`)
	if allocs := testing.AllocsPerRun(50, func() {
		if !userDBUnicode(sample) {
			t.Fatal("expected valid unicode")
		}
	}); allocs != 0 {
		t.Fatalf("userDBUnicode allocated %v times, want 0", allocs)
	}
}
