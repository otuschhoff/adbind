package stracedecode

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestAllowInterfaceVersionOnlyVariation_AllowsVersionDiff(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	binary.LittleEndian.PutUint32(ref[8:12], 32)

	live := make([]byte, len(ref))
	copy(live, ref)
	binary.LittleEndian.PutUint32(live[8:12], 33)

	ok, note := allowInterfaceVersionOnlyVariation(traceMetadata{}, protocol.WinbindCmdInterfaceVersion, ref, live)
	if !ok {
		t.Fatalf("allowInterfaceVersionOnlyVariation(traceMetadata{}, ) = false, want true")
	}
	if !strings.Contains(note, "interface_version differs") {
		t.Fatalf("note = %q, want interface_version message", note)
	}
}

func TestAllowInterfaceVersionOnlyVariation_AllowsVersionDiffForNullCmd(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	binary.LittleEndian.PutUint32(ref[8:12], 31)

	live := make([]byte, len(ref))
	copy(live, ref)
	binary.LittleEndian.PutUint32(live[8:12], 33)

	ok, note := allowInterfaceVersionOnlyVariation(traceMetadata{}, protocol.WinbindCmdNull, ref, live)
	if !ok {
		t.Fatalf("allowInterfaceVersionOnlyVariation(traceMetadata{}, WINBINDD_NULL) = false, want true")
	}
	if !strings.Contains(note, "interface_version differs") {
		t.Fatalf("note = %q, want interface_version message", note)
	}
}

func TestAllowInterfaceVersionOnlyVariation_RejectsOtherFieldDiff(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	binary.LittleEndian.PutUint32(ref[8:12], 32)

	live := make([]byte, len(ref))
	copy(live, ref)
	binary.LittleEndian.PutUint32(live[8:12], 33)
	binary.LittleEndian.PutUint32(live[4:8], 3)

	ok, _ := allowInterfaceVersionOnlyVariation(traceMetadata{}, protocol.WinbindCmdInterfaceVersionQuery, ref, live)
	if ok {
		t.Fatalf("allowInterfaceVersionOnlyVariation(traceMetadata{}, ) = true, want false when struct_version differs")
	}
}

func TestAllowInterfaceVersionOnlyVariation_RejectsNonInterfaceCmd(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	binary.LittleEndian.PutUint32(ref[8:12], 32)

	live := make([]byte, len(ref))
	copy(live, ref)
	binary.LittleEndian.PutUint32(live[8:12], 33)

	ok, _ := allowInterfaceVersionOnlyVariation(traceMetadata{}, protocol.WinbindCmdGetUserByUID, ref, live)
	if ok {
		t.Fatalf("allowInterfaceVersionOnlyVariation(traceMetadata{}, ) = true, want false for non-interface-version cmd")
	}
}

func TestAllowInfoVersionOnlyVariation_AllowsVersionDiff(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	ref[8] = '\\'
	copy(ref[9:], []byte("4.22.6\x00"))

	live := make([]byte, len(ref))
	copy(live, ref)
	copy(live[9:], []byte("adbind-dev\x00"))

	ok, note := allowInfoVersionOnlyVariation(traceMetadata{}, protocol.WinbindCmdInfo, ref, live)
	if !ok {
		t.Fatalf("allowInfoVersionOnlyVariation(traceMetadata{}, ) = false, want true")
	}
	if !strings.Contains(note, "cmd33 version differs") {
		t.Fatalf("note = %q, want cmd33 version message", note)
	}
}

func TestAllowInfoVersionOnlyVariation_RejectsOtherFieldDiff(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	ref[8] = '\\'
	copy(ref[9:], []byte("4.22.6\x00"))

	live := make([]byte, len(ref))
	copy(live, ref)
	copy(live[9:], []byte("adbind-dev\x00"))
	live[8] = '/'

	ok, _ := allowInfoVersionOnlyVariation(traceMetadata{}, protocol.WinbindCmdInfo, ref, live)
	if ok {
		t.Fatalf("allowInfoVersionOnlyVariation(traceMetadata{}, ) = true, want false when non-version fields differ")
	}
}

func TestAllowInfoVersionOnlyVariation_RejectsNonInfoCmd(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	ref[8] = '\\'
	copy(ref[9:], []byte("4.22.6\x00"))

	live := make([]byte, len(ref))
	copy(live, ref)
	copy(live[9:], []byte("adbind-dev\x00"))

	ok, _ := allowInfoVersionOnlyVariation(traceMetadata{}, protocol.WinbindCmdGetUserByName, ref, live)
	if ok {
		t.Fatalf("allowInfoVersionOnlyVariation(traceMetadata{}, ) = true, want false for non-cmd33")
	}
}

func TestAllowLookupNameNotFoundStructVersionVariation_AllowsStructVersionOnlyDiff(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 0)
	ref[8+256] = 0

	live := make([]byte, len(ref))
	copy(live, ref)
	binary.LittleEndian.PutUint32(live[4:8], 2)

	ok, note := allowLookupNameNotFoundStructVersionVariation(traceMetadata{}, protocol.WinbindCmdLookupName, ref, live)
	if !ok {
		t.Fatalf("allowLookupNameNotFoundStructVersionVariation(traceMetadata{}, ) = false, want true")
	}
	if !strings.Contains(note, "cmd22 not-found struct_version differs") || !strings.Contains(note, "continuing") {
		t.Fatalf("note = %q, want cmd22 not-found continuation message", note)
	}
}

func TestAllowLookupNameNotFoundStructVersionVariation_RejectsFoundResponse(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 0)
	ref[8+256] = 1

	live := make([]byte, len(ref))
	copy(live, ref)
	binary.LittleEndian.PutUint32(live[4:8], 2)

	ok, _ := allowLookupNameNotFoundStructVersionVariation(traceMetadata{}, protocol.WinbindCmdLookupName, ref, live)
	if ok {
		t.Fatalf("allowLookupNameNotFoundStructVersionVariation(traceMetadata{}, ) = true, want false for found response")
	}
}

func TestAllowLookupNameNotFoundStructVersionVariation_RejectsOtherPayloadDiff(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 0)
	ref[8+256] = 0

	live := make([]byte, len(ref))
	copy(live, ref)
	binary.LittleEndian.PutUint32(live[4:8], 2)
	live[8+128] = 1

	ok, _ := allowLookupNameNotFoundStructVersionVariation(traceMetadata{}, protocol.WinbindCmdLookupName, ref, live)
	if ok {
		t.Fatalf("allowLookupNameNotFoundStructVersionVariation(traceMetadata{}, ) = true, want false when non-struct bytes differ")
	}
}

func TestAllowCmd43ResponseMismatch_AllowsAndSummarizes(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	copy(ref[8:], []byte("LABD1-TL1\x00"))

	live := make([]byte, len(ref))
	copy(live, ref)
	for i := 8; i < 16; i++ {
		live[i] = 0
	}

	ok, note := allowCmd43ResponseMismatch(traceMetadata{}, protocol.WinbindCmdAllocateUID, ref, live)
	if !ok {
		t.Fatalf("allowCmd43ResponseMismatch(traceMetadata{}, ) = false, want true")
	}
	if !strings.Contains(note, "cmd43 response differs") || !strings.Contains(note, "continuing") {
		t.Fatalf("note = %q, want cmd43 one-line continuation message", note)
	}
	if !strings.Contains(note, `ref_netbios="LABD1-TL1"`) || !strings.Contains(note, `live_netbios=""`) {
		t.Fatalf("note = %q, want ref/live netbios names", note)
	}
}

func TestAllowCmd43ResponseMismatch_RejectsNonCmd43(t *testing.T) {
	ref := []byte{1, 2, 3}
	live := []byte{1, 9, 3}

	ok, _ := allowCmd43ResponseMismatch(traceMetadata{}, protocol.WinbindCmdNetBIOSName, ref, live)
	if ok {
		t.Fatalf("allowCmd43ResponseMismatch(traceMetadata{}, ) = true, want false for non-cmd43")
	}
}

func TestAllowDomainInfoDNSCaseOnlyVariation_AllowsCaseOnlyDiff(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	copy(ref[8:], []byte("LABD\x00"))
	copy(ref[8+256:], []byte("eu.example.com\x00"))
	copy(ref[8+512:], []byte("S-1-5-21-647557796-3002075530-702996772\x00"))
	ref[8+768] = 1
	ref[8+769] = 1
	ref[8+770] = 1

	live := make([]byte, len(ref))
	copy(live, ref)
	copy(live[8+256:], []byte("EU.EXAMPLE.COM\x00"))

	ok, note := allowDomainInfoDNSCaseOnlyVariation(traceMetadata{}, protocol.WinbindCmdDomainInfo, ref, live)
	if !ok {
		t.Fatalf("allowDomainInfoDNSCaseOnlyVariation(traceMetadata{}, ) = false, want true")
	}
	if !strings.Contains(note, "cmd35 dns_domain differs only in case") || !strings.Contains(note, "continuing") {
		t.Fatalf("note = %q, want cmd35 case-only continuation message", note)
	}
	if !strings.Contains(note, `ref_dns_domain="eu.example.com"`) || !strings.Contains(note, `live_dns_domain="EU.EXAMPLE.COM"`) {
		t.Fatalf("note = %q, want ref/live dns domain values", note)
	}
}

func TestAllowDomainInfoDNSCaseOnlyVariation_RejectsOtherFieldDiff(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	copy(ref[8:], []byte("LABD\x00"))
	copy(ref[8+256:], []byte("eu.example.com\x00"))
	copy(ref[8+512:], []byte("S-1-5-21-647557796-3002075530-702996772\x00"))
	ref[8+768] = 1
	ref[8+769] = 1
	ref[8+770] = 1

	live := make([]byte, len(ref))
	copy(live, ref)
	copy(live[8+256:], []byte("EU.EXAMPLE.COM\x00"))
	copy(live[8+512:], []byte("S-1-5-21-5-7-6\x00"))

	ok, _ := allowDomainInfoDNSCaseOnlyVariation(traceMetadata{}, protocol.WinbindCmdDomainInfo, ref, live)
	if ok {
		t.Fatalf("allowDomainInfoDNSCaseOnlyVariation(traceMetadata{}, ) = true, want false when SID differs")
	}
}

func TestAllowDomainInfoDNSCaseOnlyVariation_RejectsNonCmd35(t *testing.T) {
	ref := []byte{1, 2, 3}
	live := []byte{1, 9, 3}

	ok, _ := allowDomainInfoDNSCaseOnlyVariation(traceMetadata{}, protocol.WinbindCmdInfo, ref, live)
	if ok {
		t.Fatalf("allowDomainInfoDNSCaseOnlyVariation(traceMetadata{}, ) = true, want false for non-cmd35")
	}
}

func TestParseSID2XIDFromWbinfoSAndYReferenceStraces(t *testing.T) {
	tests := []struct {
		name       string
		folder     string
		wantAbbrev string
		wantID     string
		wantType   string
	}{
		{name: "wbinfo -S user", folder: "wbinfo-S", wantAbbrev: "U", wantID: "10001", wantType: "user"},
		{name: "wbinfo -Y group", folder: "wbinfo-Y", wantAbbrev: "G", wantID: "7001", wantType: "group"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stracePath := syntheticReferenceTrace(t, tt.folder)
			_, packets, err := parseStrace(t.Context(), stracePath)
			if err != nil {
				t.Fatalf("parseStrace failed: %v", err)
			}

			comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, true, false)
			respData, found := findSID2XIDResponse(comparablePackets)
			if !found {
				t.Fatalf("SID2XID response packet not found in %s", stracePath)
			}

			attrs := extractResponseAttributes(traceMetadata{}, respData, protocol.WinbindCmdPing)
			if got := attrs["xid_type_abbrev"]; got != tt.wantAbbrev {
				t.Fatalf("xid_type_abbrev = %q, want %q", got, tt.wantAbbrev)
			}
			if got := attrs["xid"]; got != tt.wantID {
				t.Fatalf("xid = %q, want %q", got, tt.wantID)
			}
			if got := attrs["xid_type"]; got != tt.wantType {
				t.Fatalf("xid_type = %q, want %q", got, tt.wantType)
			}
		})
	}
}

func TestReadWinbindResponseReadsDeclaredLength(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		if err := errors.Join(client.Close(), server.Close()); err != nil {
			t.Errorf("close response test pipe: %v", err)
		}
	})

	fixtureErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 4010)
		binary.LittleEndian.PutUint32(buf[0:4], 4010)
		binary.LittleEndian.PutUint32(buf[4:8], 2)
		buf[4008] = 0x0a
		for _, chunk := range [][]byte{buf[:8], buf[8:4008], buf[4008:]} {
			if _, err := writeFull(server, chunk); err != nil {
				fixtureErr <- errors.Join(err, server.Close())
				return
			}
		}
		fixtureErr <- server.Close()
	}()

	resp, err := readWinbindResponse(client)
	if err != nil {
		t.Fatalf("readWinbindResponse() returned error: %v", err)
	}
	if len(resp) != 4010 {
		t.Fatalf("readWinbindResponse() length = %d, want 4010", len(resp))
	}
	if got := binary.LittleEndian.Uint32(resp[0:4]); got != 4010 {
		t.Fatalf("readWinbindResponse() header length = %d, want 4010", got)
	}
	if got := binary.LittleEndian.Uint32(resp[4:8]); got != 2 {
		t.Fatalf("readWinbindResponse() structVersion = %d, want 2", got)
	}
	if resp[4008] != 0x0a {
		t.Fatalf("readWinbindResponse() extra byte = 0x%02x, want 0x0a", resp[4008])
	}
	if err := <-fixtureErr; err != nil {
		t.Fatalf("write response test fixture: %v", err)
	}
}

func TestWriteWinbindRequestSplitsTrailingSideband(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		if err := errors.Join(client.Close(), server.Close()); err != nil {
			t.Errorf("close request test pipe: %v", err)
		}
	})

	recorder := &recordingConn{Conn: client}
	raw := make([]byte, 2128+46)
	binary.LittleEndian.PutUint32(raw[0:4], 2128)
	binary.LittleEndian.PutUint32(raw[4:8], protocol.WinbindCmdPing)
	copy(raw[2128:], []byte("S-1-5-21-647557796-3002075530-702996772-12749"))

	done := make(chan error, 1)
	go func() {
		done <- writeWinbindRequest(recorder, raw)
		_ = recorder.Close()
	}()

	declared := make([]byte, 2128)
	if _, err := io.ReadFull(server, declared); err != nil {
		t.Fatalf("failed to read declared request bytes: %v", err)
	}
	sideband := make([]byte, 46)
	if _, err := io.ReadFull(server, sideband); err != nil {
		t.Fatalf("failed to read sideband bytes: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(recorder.writes) != 2 {
		t.Fatalf("writeWinbindRequest() writes = %d, want 2", len(recorder.writes))
	}
	if !bytes.Equal(recorder.writes[0], raw[:2128]) {
		t.Fatalf("writeWinbindRequest() first write mismatch")
	}
	if !bytes.Equal(recorder.writes[1], raw[2128:]) {
		t.Fatalf("writeWinbindRequest() sideband write mismatch")
	}
}

func findSID2XIDResponse(packets []comparePacket) ([]byte, bool) {
	for i := 0; i+1 < len(packets); i++ {
		if packets[i].op != "write" || packets[i].cmd != protocol.WinbindCmdPing {
			continue
		}
		if packets[i+1].op != "read" {
			continue
		}
		_, extra := splitResponsePayload(packets[i+1].data)
		if _, _, ok := parseSID2XIDExtra(extra); ok {
			return packets[i+1].data, true
		}
	}
	return nil, false
}

func makeRequestWithCmdAndUser(cmd uint32, user string) []byte {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(requestSize))
	binary.LittleEndian.PutUint32(buf[4:8], cmd)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], []byte(user+"\x00"))
	return buf
}

func TestCmd43NameToSidCompatCommandNames(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "-n", "DOMAIN\\user"}, nil)

	var req protocol.WinbinddRequest
	req.Cmd = protocol.WinbindCmdAllocateUID
	copy(req.Agent[:], []byte("wbinfo\x00"))

	if got := commandNameForRequest(meta, &req, nil); got != "WINBINDD_NETBIOS_NAME" {
		t.Fatalf("commandNameForRequest(meta, ) = %q, want %q", got, "WINBINDD_NETBIOS_NAME")
	}
	if got := commandNameForResponse(meta, protocol.WinbindCmdAllocateUID, nil); got != "WINBINDD_NETBIOS_NAME" {
		t.Fatalf("commandNameForResponse(meta, ) = %q, want %q", got, "WINBINDD_NETBIOS_NAME")
	}
	if got := resolveEffectiveResponseCmd(meta, protocol.WinbindCmdAllocateUID, "WINBINDD_NETBIOS_NAME"); got != protocol.WinbindCmdNetBIOSName {
		t.Fatalf("resolveEffectiveResponseCmd(meta, ) = %d, want %d", got, protocol.WinbindCmdNetBIOSName)
	}
}

func TestRemapRequestForLiveCompatCmd43NameToSid(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "-n", "DOMAIN\\user"}, nil)

	raw := makeRequestWithCmdAndUser(protocol.WinbindCmdAllocateUID, "wbinfo")
	remapped := remapRequestForLiveCompat(meta, raw)

	if got := binary.LittleEndian.Uint32(raw[4:8]); got != protocol.WinbindCmdAllocateUID {
		t.Fatalf("original cmd modified to %d, want %d", got, protocol.WinbindCmdAllocateUID)
	}
	if got := binary.LittleEndian.Uint32(remapped[4:8]); got != protocol.WinbindCmdNetBIOSName {
		t.Fatalf("remapped cmd = %d, want %d", got, protocol.WinbindCmdNetBIOSName)
	}
}

func TestRemapRequestForLiveCompatCmd43NonNameToSidUnchanged(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "-S", "S-1-5-21-5-7-6-1000"}, nil)

	raw := makeRequestWithCmdAndUser(protocol.WinbindCmdAllocateUID, "wbinfo")
	remapped := remapRequestForLiveCompat(meta, raw)

	if got := binary.LittleEndian.Uint32(remapped[4:8]); got != protocol.WinbindCmdAllocateUID {
		t.Fatalf("remapped cmd = %d, want %d", got, protocol.WinbindCmdAllocateUID)
	}
}

func TestCmd13AuthenticateCompatCommandNames(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "--authenticate=user01"}, nil)

	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = protocol.WinbindCmdLookupName
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("user01\x00"))
	copy(req.AgentExtra[40:], []byte("TAIL9\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])

	if got := commandNameForRequest(meta, &req, buf); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForRequest(meta, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
	if got := commandNameForResponse(meta, protocol.WinbindCmdLookupName, nil); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForResponse(meta, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
	if got := resolveEffectiveResponseCmd(meta, protocol.WinbindCmdLookupName, "WINBINDD_PAM_AUTH"); got != protocol.WinbindCmdPAMAuth {
		t.Fatalf("resolveEffectiveResponseCmd(meta, ) = %d, want %d", got, protocol.WinbindCmdPAMAuth)
	}
}

func TestRemapRequestForLiveCompatCmd13Authenticate(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "--authenticate=user01"}, nil)

	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(requestSize))
	binary.LittleEndian.PutUint32(buf[4:8], protocol.WinbindCmdLookupName)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], []byte("wbinfo\x00"))
	copy(buf[24+protocol.WinbindFixedStringLen+40:24+protocol.WinbindFixedStringLen*2], []byte("user01\x00"))
	copy(buf[24+protocol.WinbindFixedStringLen*2+40:24+protocol.WinbindFixedStringLen*3], []byte("TAIL9\x00"))

	remapped := remapRequestForLiveCompat(meta, buf)

	if got := binary.LittleEndian.Uint32(remapped[4:8]); got != protocol.WinbindCmdPAMAuth {
		t.Fatalf("remapped cmd = %d, want %d", got, protocol.WinbindCmdPAMAuth)
	}

	req, err := protocol.ParseRequest(remapped)
	if err != nil {
		t.Fatalf("ParseRequest(remapped) failed: %v", err)
	}
	if got := protocol.ExtractString(req.Agent[40:]); got != "user01" {
		t.Fatalf("agent username = %q, want %q", got, "user01")
	}
	if got := protocol.ExtractString(req.Data[:]); got != "TAIL9" {
		t.Fatalf("data password tail = %q, want %q", got, "TAIL9")
	}
}

func TestCmd13Krb5AuthCompatCommandNames(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "--krb5auth=user01"}, nil)

	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = protocol.WinbindCmdLookupName
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("user01\x00"))
	copy(req.AgentExtra[40:], []byte("00001\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])

	if got := commandNameForRequest(meta, &req, buf); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForRequest(meta, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
	if got := commandNameForResponse(meta, protocol.WinbindCmdLookupName, nil); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForResponse(meta, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
}

func TestRemapRequestForLiveCompatCmd13Krb5Auth(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "--krb5auth=user01"}, nil)

	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(requestSize))
	binary.LittleEndian.PutUint32(buf[4:8], protocol.WinbindCmdLookupName)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], []byte("wbinfo\x00"))
	copy(buf[24+protocol.WinbindFixedStringLen+40:24+protocol.WinbindFixedStringLen*2], []byte("user01\x00"))
	copy(buf[24+protocol.WinbindFixedStringLen*2+40:24+protocol.WinbindFixedStringLen*3], []byte("00001\x00"))

	remapped := remapRequestForLiveCompat(meta, buf)

	if got := binary.LittleEndian.Uint32(remapped[4:8]); got != protocol.WinbindCmdPAMAuth {
		t.Fatalf("remapped cmd = %d, want %d", got, protocol.WinbindCmdPAMAuth)
	}

	req, err := protocol.ParseRequest(remapped)
	if err != nil {
		t.Fatalf("ParseRequest(remapped) failed: %v", err)
	}
	if got := protocol.ExtractString(req.Data[:]); got != "00001" {
		t.Fatalf("data remap token = %q, want %q", got, "00001")
	}
}

func TestCmd13PamLogonCompatCommandNames(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "--pam-logon=user01"}, nil)

	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = protocol.WinbindCmdLookupName
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("user01\x00"))
	copy(req.AgentExtra[40:], []byte("00001\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])

	if got := commandNameForRequest(meta, &req, buf); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForRequest(meta, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
	if got := commandNameForResponse(meta, protocol.WinbindCmdLookupName, nil); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForResponse(meta, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
}

func TestRemapRequestForLiveCompatCmd13PamLogon(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "--pam-logon=user01"}, nil)

	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(requestSize))
	binary.LittleEndian.PutUint32(buf[4:8], protocol.WinbindCmdLookupName)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], []byte("wbinfo\x00"))
	copy(buf[24+protocol.WinbindFixedStringLen+40:24+protocol.WinbindFixedStringLen*2], []byte("user01\x00"))
	copy(buf[24+protocol.WinbindFixedStringLen*2+40:24+protocol.WinbindFixedStringLen*3], []byte("00001\x00"))

	remapped := remapRequestForLiveCompat(meta, buf)

	if got := binary.LittleEndian.Uint32(remapped[4:8]); got != protocol.WinbindCmdPAMAuth {
		t.Fatalf("remapped cmd = %d, want %d", got, protocol.WinbindCmdPAMAuth)
	}

	req, err := protocol.ParseRequest(remapped)
	if err != nil {
		t.Fatalf("ParseRequest(remapped) failed: %v", err)
	}
	if got := protocol.ExtractString(req.Data[:]); got != "00001" {
		t.Fatalf("data remap token = %q, want %q", got, "00001")
	}
}

func TestCmd13PamWinbindCompatCommandNames(t *testing.T) {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = protocol.WinbindCmdLookupName
	copy(req.Agent[:], []byte("PAM_WINBIND[sudo]\x00"))
	copy(req.Agent[40:], []byte("user01\x00"))
	copy(req.AgentExtra[40:], []byte("3049\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])

	if got := commandNameForRequest(traceMetadata{}, &req, buf); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForRequest(traceMetadata{}, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
	if got := extractRequestAttributes(traceMetadata{}, buf)["auth_username"]; got != "\"user01\"" {
		t.Fatalf("auth_username = %q, want %q", got, "\"user01\"")
	}
}

func TestRemapRequestForLiveCompatCmd13PamWinbind(t *testing.T) {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(requestSize))
	binary.LittleEndian.PutUint32(buf[4:8], protocol.WinbindCmdLookupName)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], []byte("PAM_WINBIND[sudo]\x00"))
	copy(buf[24+protocol.WinbindFixedStringLen+40:24+protocol.WinbindFixedStringLen*2], []byte("user01\x00"))
	copy(buf[24+protocol.WinbindFixedStringLen*2+40:24+protocol.WinbindFixedStringLen*3], []byte("3049\x00"))

	remapped := remapRequestForLiveCompat(traceMetadata{}, buf)

	if got := binary.LittleEndian.Uint32(remapped[4:8]); got != protocol.WinbindCmdPAMAuth {
		t.Fatalf("remapped cmd = %d, want %d", got, protocol.WinbindCmdPAMAuth)
	}

	req, err := protocol.ParseRequest(remapped)
	if err != nil {
		t.Fatalf("ParseRequest(remapped) failed: %v", err)
	}
	if got := protocol.ExtractString(req.Agent[40:]); got != "user01" {
		t.Fatalf("agent username = %q, want %q", got, "user01")
	}
	if got := protocol.ExtractString(req.Data[:]); got != "3049" {
		t.Fatalf("data remap token = %q, want %q", got, "3049")
	}
}

func TestCmd13Proto31AlwaysPamAuthCommandName(t *testing.T) {
	meta := traceMetadata{version: 31}

	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = protocol.WinbindCmdLookupName
	copy(req.Agent[:], []byte("wbinfo\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])

	if got := commandNameForRequest(meta, &req, buf); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForRequest(meta, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
	if got := commandNameForResponse(meta, protocol.WinbindCmdLookupName, nil); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForResponse(meta, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
}

func TestRemapRequestForLiveCompatCmd13Proto31AlwaysPamAuth(t *testing.T) {
	meta := traceMetadata{version: 31}

	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(requestSize))
	binary.LittleEndian.PutUint32(buf[4:8], protocol.WinbindCmdLookupName)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], []byte("wbinfo\x00"))

	remapped := remapRequestForLiveCompat(meta, buf)

	if got := binary.LittleEndian.Uint32(remapped[4:8]); got != protocol.WinbindCmdPAMAuth {
		t.Fatalf("remapped cmd = %d, want %d", got, protocol.WinbindCmdPAMAuth)
	}
}

func TestExtractCompatCmd13AuthPasswordPrefixPlusTail(t *testing.T) {
	var req protocol.WinbinddRequest
	req.Cmd = protocol.WinbindCmdLookupName
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("user01\x00"))
	protocol.SetString(req.Data[:], "AUTHMASK0")
	copy(req.AgentExtra[40:], []byte("TAIL9\x00"))

	if got := extractCompatCmd13AuthPassword(&req, nil); got != "AUTHMASK0TAIL9" {
		t.Fatalf("extractCompatCmd13AuthPassword() = %q, want %q", got, "AUTHMASK0TAIL9")
	}
}

func TestExtractCompatCmd13AuthPasswordFromAgentExtraOffset32(t *testing.T) {
	var req protocol.WinbinddRequest
	req.Cmd = protocol.WinbindCmdLookupName
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("user01\x00"))
	copy(req.AgentExtra[32:], []byte("AUTHMASK00001\x00"))

	if got := extractCompatCmd13AuthPassword(&req, nil); got != "AUTHMASK00001" {
		t.Fatalf("extractCompatCmd13AuthPassword() = %q, want %q", got, "AUTHMASK00001")
	}
}

func TestExtractRequestAttributesGetPwSidCompat(t *testing.T) {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = compatWinbinddGetPwSid
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("S-1-5-21-5-7-6-7507\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	binary.LittleEndian.PutUint32(buf[8:12], req.OrigCmd)
	binary.LittleEndian.PutUint32(buf[12:16], req.Pid)
	binary.LittleEndian.PutUint32(buf[16:20], req.Flags)
	binary.LittleEndian.PutUint32(buf[20:24], req.ExtraLen)
	copy(buf[24:24+protocol.WinbindFixedStringLen], req.Domain[:])
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3:24+protocol.WinbindFixedStringLen*3+4], req.UID)
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3+4:24+protocol.WinbindFixedStringLen*3+8], req.GID)
	copy(buf[24+protocol.WinbindFixedStringLen*3+8:], req.Data[:])

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["cmd"]; got != "3 (WINBINDD_GETPWSID)" {
		t.Fatalf("cmd attribute = %q, want %q", got, "3 (WINBINDD_GETPWSID)")
	}
	if got := attrs["target_sid"]; got != "\"S-1-5-21-5-7-6-7507\"" {
		t.Fatalf("target_sid attribute = %q, want %q", got, "\"S-1-5-21-5-7-6-7507\"")
	}
	if got := commandNameForResponse(traceMetadata{}, compatWinbinddGetPwSid, nil); got != "WINBINDD_GETPWSID" {
		t.Fatalf("commandNameForResponse(traceMetadata{}, ) = %q, want %q", got, "WINBINDD_GETPWSID")
	}
}

func TestExtractRequestAttributesLookupSIDCompat(t *testing.T) {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = compatWinbinddLookupSid
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[32:], []byte("S-1-5-21-5-7-6-7507\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	binary.LittleEndian.PutUint32(buf[8:12], req.OrigCmd)
	binary.LittleEndian.PutUint32(buf[12:16], req.Pid)
	binary.LittleEndian.PutUint32(buf[16:20], req.Flags)
	binary.LittleEndian.PutUint32(buf[20:24], req.ExtraLen)
	copy(buf[24:24+protocol.WinbindFixedStringLen], req.Domain[:])
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3:24+protocol.WinbindFixedStringLen*3+4], req.UID)
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3+4:24+protocol.WinbindFixedStringLen*3+8], req.GID)
	copy(buf[24+protocol.WinbindFixedStringLen*3+8:], req.Data[:])

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["cmd"]; got != "21 (WINBINDD_LOOKUPSID)" {
		t.Fatalf("cmd attribute = %q, want %q", got, "21 (WINBINDD_LOOKUPSID)")
	}
	if got := attrs["target_sid"]; got != strconv.Quote("S-1-5-21-5-7-6-7507") {
		t.Fatalf("target_sid attribute = %q, want %q", got, strconv.Quote("S-1-5-21-5-7-6-7507"))
	}
	if _, ok := attrs["agent_lookup"]; ok {
		t.Fatalf("agent_lookup attribute unexpectedly present: %q", attrs["agent_lookup"])
	}
}

func TestExtractRequestAttributesGetUserSIDsCompat(t *testing.T) {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = compatWinbinddGetUserSIDs
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("S-1-5-21-5-7-6-7507\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	binary.LittleEndian.PutUint32(buf[8:12], req.OrigCmd)
	binary.LittleEndian.PutUint32(buf[12:16], req.Pid)
	binary.LittleEndian.PutUint32(buf[16:20], req.Flags)
	binary.LittleEndian.PutUint32(buf[20:24], req.ExtraLen)
	copy(buf[24:24+protocol.WinbindFixedStringLen], req.Domain[:])
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3:24+protocol.WinbindFixedStringLen*3+4], req.UID)
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3+4:24+protocol.WinbindFixedStringLen*3+8], req.GID)
	copy(buf[24+protocol.WinbindFixedStringLen*3+8:], req.Data[:])

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["cmd"]; got != "44 (WINBINDD_GETUSERSIDS)" {
		t.Fatalf("cmd attribute = %q, want %q", got, "44 (WINBINDD_GETUSERSIDS)")
	}
	if got := attrs["target_sid"]; got != "\"S-1-5-21-5-7-6-7507\"" {
		t.Fatalf("target_sid attribute = %q, want %q", got, "\"S-1-5-21-5-7-6-7507\"")
	}
	if got := commandNameForResponse(traceMetadata{}, compatWinbinddGetUserSIDs, nil); got != "WINBINDD_GETUSERSIDS" {
		t.Fatalf("commandNameForResponse(traceMetadata{}, ) = %q, want %q", got, "WINBINDD_GETUSERSIDS")
	}
}

func TestExtractRequestAttributesGetUserDomGroupsCompat(t *testing.T) {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = compatWinbinddGetUserDomGroups
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("S-1-5-21-5-7-6-7507\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	binary.LittleEndian.PutUint32(buf[8:12], req.OrigCmd)
	binary.LittleEndian.PutUint32(buf[12:16], req.Pid)
	binary.LittleEndian.PutUint32(buf[16:20], req.Flags)
	binary.LittleEndian.PutUint32(buf[20:24], req.ExtraLen)
	copy(buf[24:24+protocol.WinbindFixedStringLen], req.Domain[:])
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3:24+protocol.WinbindFixedStringLen*3+4], req.UID)
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3+4:24+protocol.WinbindFixedStringLen*3+8], req.GID)
	copy(buf[24+protocol.WinbindFixedStringLen*3+8:], req.Data[:])

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["cmd"]; got != "45 (WINBINDD_GETUSERDOMGROUPS)" {
		t.Fatalf("cmd attribute = %q, want %q", got, "45 (WINBINDD_GETUSERDOMGROUPS)")
	}
	if got := attrs["target_sid"]; got != "\"S-1-5-21-5-7-6-7507\"" {
		t.Fatalf("target_sid attribute = %q, want %q", got, "\"S-1-5-21-5-7-6-7507\"")
	}
	if got := commandNameForResponse(traceMetadata{}, compatWinbinddGetUserDomGroups, nil); got != "WINBINDD_GETUSERDOMGROUPS" {
		t.Fatalf("commandNameForResponse(traceMetadata{}, ) = %q, want %q", got, "WINBINDD_GETUSERDOMGROUPS")
	}
}

func TestExtractRequestAttributesGetSidAliasesCompat(t *testing.T) {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = compatWinbinddGetSidAliases
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("S-1-5-21-5-7-6-7507\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	binary.LittleEndian.PutUint32(buf[8:12], req.OrigCmd)
	binary.LittleEndian.PutUint32(buf[12:16], req.Pid)
	binary.LittleEndian.PutUint32(buf[16:20], req.Flags)
	binary.LittleEndian.PutUint32(buf[20:24], req.ExtraLen)
	copy(buf[24:24+protocol.WinbindFixedStringLen], req.Domain[:])
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3:24+protocol.WinbindFixedStringLen*3+4], req.UID)
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3+4:24+protocol.WinbindFixedStringLen*3+8], req.GID)
	copy(buf[24+protocol.WinbindFixedStringLen*3+8:], req.Data[:])

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["cmd"]; got != "46 (WINBINDD_GETSIDALIASES)" {
		t.Fatalf("cmd attribute = %q, want %q", got, "46 (WINBINDD_GETSIDALIASES)")
	}
	if got := attrs["target_sid"]; got != "\"S-1-5-21-5-7-6-7507\"" {
		t.Fatalf("target_sid attribute = %q, want %q", got, "\"S-1-5-21-5-7-6-7507\"")
	}
	if got := commandNameForResponse(traceMetadata{}, compatWinbinddGetSidAliases, nil); got != "WINBINDD_GETSIDALIASES" {
		t.Fatalf("commandNameForResponse(traceMetadata{}, ) = %q, want %q", got, "WINBINDD_GETSIDALIASES")
	}
}

func TestExtractRequestAttributesGetSidAliasesCompatRaw47(t *testing.T) {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = compatWinbinddGetSidAliasesV2
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("S-1-5-21-5-7-6-7507\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	binary.LittleEndian.PutUint32(buf[8:12], req.OrigCmd)
	binary.LittleEndian.PutUint32(buf[12:16], req.Pid)
	binary.LittleEndian.PutUint32(buf[16:20], req.Flags)
	binary.LittleEndian.PutUint32(buf[20:24], req.ExtraLen)
	copy(buf[24:24+protocol.WinbindFixedStringLen], req.Domain[:])
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3:24+protocol.WinbindFixedStringLen*3+4], req.UID)
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3+4:24+protocol.WinbindFixedStringLen*3+8], req.GID)
	copy(buf[24+protocol.WinbindFixedStringLen*3+8:], req.Data[:])

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["cmd"]; got != "47 (WINBINDD_GETSIDALIASES)" {
		t.Fatalf("cmd attribute = %q, want %q", got, "47 (WINBINDD_GETSIDALIASES)")
	}
	if got := attrs["target_sid"]; got != strconv.Quote("S-1-5-21-5-7-6-7507") {
		t.Fatalf("target_sid attribute = %q, want %q", got, strconv.Quote("S-1-5-21-5-7-6-7507"))
	}
	if got := commandNameForResponse(traceMetadata{}, compatWinbinddGetSidAliasesV2, nil); got != "WINBINDD_GETSIDALIASES" {
		t.Fatalf("commandNameForResponse(traceMetadata{}, ) = %q, want %q", got, "WINBINDD_GETSIDALIASES")
	}
}

func TestParseGetUserSIDsFromReferenceStrace(t *testing.T) {
	const wantSID = "S-1-5-21-647557796-3002075530-702996772-7507"

	stracePath := syntheticReferenceTrace(t, "wbinfo--user-sids")
	_, packets, err := parseStrace(t.Context(), stracePath)
	if err != nil {
		t.Fatalf("parseStrace failed: %v", err)
	}

	comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, true, false)
	var reqData []byte
	respData, found := findCompatGetUserSIDsResponse(comparablePackets)
	if !found {
		t.Fatalf("GETUSERSIDS response packet not found in %s", stracePath)
	}
	for _, packet := range comparablePackets {
		if packet.op == "write" && packet.cmd == compatWinbinddGetUserSIDs {
			reqData = packet.data
			break
		}
	}
	if reqData == nil {
		t.Fatalf("GETUSERSIDS request packet not found in %s", stracePath)
	}

	reqAttrs := extractRequestAttributes(traceMetadata{}, reqData)
	if got := reqAttrs["cmd"]; got != "44 (WINBINDD_GETUSERSIDS)" {
		t.Fatalf("request cmd = %q, want %q", got, "44 (WINBINDD_GETUSERSIDS)")
	}
	if got := reqAttrs["target_sid"]; got != strconv.Quote(wantSID) {
		t.Fatalf("request target_sid = %q, want %q", got, strconv.Quote(wantSID))
	}

	attrs := extractResponseAttributes(traceMetadata{}, respData, compatWinbinddGetUserSIDs)
	if got := attrs["sid_count_header"]; got != "156" {
		t.Fatalf("sid_count_header = %q, want %q", got, "156")
	}
	if got := attrs["user_sid"]; got != strconv.Quote(wantSID) {
		t.Fatalf("user_sid = %q, want %q", got, strconv.Quote(wantSID))
	}
	count, err := strconv.Atoi(attrs["sid_count"])
	if err != nil {
		t.Fatalf("sid_count parse failed: %v", err)
	}
	if count != 156 {
		t.Fatalf("sid_count = %d, want %d", count, 156)
	}
}

func TestParseGetUserSIDsFromFailReferenceStraceCmd45UsesFullSID(t *testing.T) {
	const wantSID = "S-1-5-21-647557796-3002075530-702996772-12749"

	stracePath := syntheticReferenceTrace(t, "fail-user-sids")
	_, packets, err := parseStrace(t.Context(), stracePath)
	if err != nil {
		t.Fatalf("parseStrace failed: %v", err)
	}

	comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, true, false)
	var reqData []byte
	for _, packet := range comparablePackets {
		if packet.op == "write" && packet.cmd == compatWinbinddGetUserDomGroups {
			reqData = packet.data
			break
		}
	}
	if reqData == nil {
		t.Fatalf("GETUSERDOMGROUPS request packet not found in %s", stracePath)
	}

	reqAttrs := extractRequestAttributes(traceMetadata{}, reqData)
	if got := reqAttrs["cmd"]; got != "45 (WINBINDD_GETUSERDOMGROUPS)" {
		t.Fatalf("request cmd = %q, want %q", got, "45 (WINBINDD_GETUSERDOMGROUPS)")
	}
	if got := reqAttrs["target_sid"]; got != strconv.Quote(wantSID) {
		t.Fatalf("request target_sid = %q, want %q", got, strconv.Quote(wantSID))
	}
}

func TestParseGetPwSidFromReferenceStrace(t *testing.T) {
	const wantSID = "S-1-5-21-647557796-3002075530-702996772-7507"
	wantPasswdLine := strings.Join([]string{
		"user01", "*", "10001", "5000", "Example User One (Consultant)", "/fme/users/user01", "/bin/bash",
	}, ":")

	stracePath := syntheticReferenceTrace(t, "wbinfo--user-sidinfo")
	_, packets, err := parseStrace(t.Context(), stracePath)
	if err != nil {
		t.Fatalf("parseStrace failed: %v", err)
	}

	comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, true, false)
	var reqData []byte
	respData, found := findCompatGetPwSidResponse(comparablePackets)
	if !found {
		t.Fatalf("GETPWSID response packet not found in %s", stracePath)
	}
	for _, packet := range comparablePackets {
		if packet.op == "write" && packet.cmd == compatWinbinddGetPwSid {
			reqData = packet.data
			break
		}
	}
	if reqData == nil {
		t.Fatalf("GETPWSID request packet not found in %s", stracePath)
	}

	reqAttrs := extractRequestAttributes(traceMetadata{}, reqData)
	if got := reqAttrs["cmd"]; got != "3 (WINBINDD_GETPWSID)" {
		t.Fatalf("request cmd = %q, want %q", got, "3 (WINBINDD_GETPWSID)")
	}
	if got := reqAttrs["target_sid"]; got != strconv.Quote(wantSID) {
		t.Fatalf("request target_sid = %q, want %q", got, strconv.Quote(wantSID))
	}

	attrs := extractResponseAttributes(traceMetadata{}, respData, compatWinbinddGetPwSid)
	if got := attrs["pw_name"]; got != strconv.Quote("user01") {
		t.Fatalf("pw_name = %q, want %q", got, strconv.Quote("user01"))
	}
	if got := attrs["pw_uid"]; got != "10001" {
		t.Fatalf("pw_uid = %q, want %q", got, "10001")
	}
	if got := attrs["pw_gid"]; got != "5000" {
		t.Fatalf("pw_gid = %q, want %q", got, "5000")
	}
	if got := attrs["passwd_line"]; got != strconv.Quote(wantPasswdLine) {
		t.Fatalf("passwd_line = %q, want %q", got, strconv.Quote(wantPasswdLine))
	}
}

func TestParseGetUserDomGroupsFromReferenceStrace(t *testing.T) {
	const wantSID = "S-1-5-21-647557796-3002075530-702996772-7507"

	stracePath := syntheticReferenceTrace(t, "wbinfo--user-domgroups")
	_, packets, err := parseStrace(t.Context(), stracePath)
	if err != nil {
		t.Fatalf("parseStrace failed: %v", err)
	}

	comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, true, false)
	var reqData []byte
	respData, found := findCompatGetUserDomGroupsResponse(comparablePackets)
	if !found {
		t.Fatalf("GETUSERDOMGROUPS response packet not found in %s", stracePath)
	}
	for _, packet := range comparablePackets {
		if packet.op == "write" && packet.cmd == compatWinbinddGetUserDomGroups {
			reqData = packet.data
			break
		}
	}
	if reqData == nil {
		t.Fatalf("GETUSERDOMGROUPS request packet not found in %s", stracePath)
	}

	reqAttrs := extractRequestAttributes(traceMetadata{}, reqData)
	if got := reqAttrs["cmd"]; got != "45 (WINBINDD_GETUSERDOMGROUPS)" {
		t.Fatalf("request cmd = %q, want %q", got, "45 (WINBINDD_GETUSERDOMGROUPS)")
	}
	if got := reqAttrs["target_sid"]; got != strconv.Quote(wantSID) {
		t.Fatalf("request target_sid = %q, want %q", got, strconv.Quote(wantSID))
	}

	attrs := extractResponseAttributes(traceMetadata{}, respData, compatWinbinddGetUserDomGroups)
	if got := attrs["sid_count_header"]; got != "156" {
		t.Fatalf("sid_count_header = %q, want %q", got, "156")
	}
	if got := attrs["user_sid"]; got != strconv.Quote(wantSID) {
		t.Fatalf("user_sid = %q, want %q", got, strconv.Quote(wantSID))
	}
	count, err := strconv.Atoi(attrs["sid_count"])
	if err != nil {
		t.Fatalf("sid_count parse failed: %v", err)
	}
	if count != 156 {
		t.Fatalf("sid_count = %d, want %d", count, 156)
	}
}

func TestParseGetSidAliasesFromReferenceStrace(t *testing.T) {
	const wantSID = "S-1-5-21-647557796-3002075530-702996772-7507"
	const wantAlias = "S-1-5-21-647557796-3002075530-702996772-26265"

	stracePath := syntheticReferenceTrace(t, "wbinfo--sid-aliases")
	_, packets, err := parseStrace(t.Context(), stracePath)
	if err != nil {
		t.Fatalf("parseStrace failed: %v", err)
	}

	comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, true, false)
	var reqData []byte
	respData, found := findCompatGetSidAliasesResponse(comparablePackets)
	if !found {
		t.Fatalf("GETSIDALIASES response packet not found in %s", stracePath)
	}
	for _, packet := range comparablePackets {
		if packet.op == "write" && packet.cmd == compatWinbinddGetSidAliases {
			reqData = packet.data
			break
		}
	}
	if reqData == nil {
		t.Fatalf("GETSIDALIASES request packet not found in %s", stracePath)
	}

	reqAttrs := extractRequestAttributes(traceMetadata{}, reqData)
	if got := reqAttrs["cmd"]; got != "46 (WINBINDD_GETSIDALIASES)" {
		t.Fatalf("request cmd = %q, want %q", got, "46 (WINBINDD_GETSIDALIASES)")
	}
	if got := reqAttrs["target_sid"]; got != strconv.Quote(wantSID) {
		t.Fatalf("request target_sid = %q, want %q", got, strconv.Quote(wantSID))
	}

	attrs := extractResponseAttributes(traceMetadata{}, respData, compatWinbinddGetSidAliases)
	if got := attrs["sid_count_header"]; got != "4" {
		t.Fatalf("sid_count_header = %q, want %q", got, "4")
	}
	if got := attrs["alias_sid"]; got != strconv.Quote(wantAlias) {
		t.Fatalf("alias_sid = %q, want %q", got, strconv.Quote(wantAlias))
	}
	count, err := strconv.Atoi(attrs["sid_count"])
	if err != nil {
		t.Fatalf("sid_count parse failed: %v", err)
	}
	if count != 4 {
		t.Fatalf("sid_count = %d, want %d", count, 4)
	}
}

func TestCollectComparablePacketsGetSidAliasesRaw47KeepsSidebandAttached(t *testing.T) {
	stracePath := syntheticReferenceTrace(t, "fail-sid-aliases")
	_, packets, err := parseStrace(t.Context(), stracePath)
	if err != nil {
		t.Fatalf("parseStrace failed: %v", err)
	}

	comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, true, false)
	for i := 0; i < len(comparablePackets); i++ {
		packet := comparablePackets[i]
		if packet.op != "write" || !isCompatGetSidAliasesCmd(packet.cmd) {
			continue
		}
		reqAttrs := extractRequestAttributes(traceMetadata{}, packet.data)
		if got := reqAttrs["cmd"]; got != "47 (WINBINDD_GETSIDALIASES)" {
			t.Fatalf("cmd attribute = %q, want %q", got, "47 (WINBINDD_GETSIDALIASES)")
		}
		if got := reqAttrs["target_sid"]; got != strconv.Quote("S-1-5-21-647557796-3002075530-702996772-12749") {
			t.Fatalf("target_sid attribute = %q, want %q", got, strconv.Quote("S-1-5-21-647557796-3002075530-702996772-12749"))
		}
		if i+1 >= len(comparablePackets) || comparablePackets[i+1].op != "read" {
			nextOp := "<end>"
			if i+1 < len(comparablePackets) {
				nextOp = comparablePackets[i+1].op
			}
			t.Fatalf("next packet after GETSIDALIASES write is %q, want read", nextOp)
		}
		return
	}
	t.Fatalf("GETSIDALIASES write packet not found in %s", stracePath)
}

func findCompatGetUserSIDsResponse(packets []comparePacket) ([]byte, bool) {
	for i := 0; i+1 < len(packets); i++ {
		if packets[i].op != "write" || packets[i].cmd != compatWinbinddGetUserSIDs {
			continue
		}
		if packets[i+1].op != "read" {
			continue
		}
		return packets[i+1].data, true
	}
	return nil, false
}

func findCompatGetPwSidResponse(packets []comparePacket) ([]byte, bool) {
	for i := 0; i+1 < len(packets); i++ {
		if packets[i].op != "write" || packets[i].cmd != compatWinbinddGetPwSid {
			continue
		}
		if packets[i+1].op != "read" {
			continue
		}
		return packets[i+1].data, true
	}
	return nil, false
}

func findCompatGetUserDomGroupsResponse(packets []comparePacket) ([]byte, bool) {
	for i := 0; i+1 < len(packets); i++ {
		if packets[i].op != "write" || packets[i].cmd != compatWinbinddGetUserDomGroups {
			continue
		}
		if packets[i+1].op != "read" {
			continue
		}
		return packets[i+1].data, true
	}
	return nil, false
}

func findCompatGetSidAliasesResponse(packets []comparePacket) ([]byte, bool) {
	for i := 0; i+1 < len(packets); i++ {
		if packets[i].op != "write" || !isCompatGetSidAliasesCmd(packets[i].cmd) {
			continue
		}
		if packets[i+1].op != "read" {
			continue
		}
		return packets[i+1].data, true
	}
	return nil, false
}

func TestExtractLookupNameComponents_NullSeparatedDomainAndUser(t *testing.T) {
	var req protocol.WinbinddRequest
	copy(req.Agent[40:], []byte("LABD\x00user01\x00"))

	domain, user := extractLookupNameComponents(traceMetadata{}, &req)
	if domain != "LABD" {
		t.Fatalf("domain = %q, want %q", domain, "LABD")
	}
	if user != "user01" {
		t.Fatalf("user = %q, want %q", user, "user01")
	}
}

func TestExtractLookupNameFromAgentField_NullSeparatedDomainAndUser(t *testing.T) {
	var req protocol.WinbinddRequest
	copy(req.Agent[40:], []byte("LABD\x00user01\x00"))

	if got := extractLookupNameFromAgentField(traceMetadata{}, &req); got != "user01" {
		t.Fatalf("extractLookupNameFromAgentField(traceMetadata{}, ) = %q, want %q", got, "user01")
	}
}

func TestExtractLookupNameComponents_UsernameAfterZeroGap(t *testing.T) {
	var req protocol.WinbinddRequest
	copy(req.Agent[40:], []byte("LABD\x00"))
	copy(req.AgentExtra[40:], []byte("user01\x00"))

	domain, user := extractLookupNameComponents(traceMetadata{}, &req)
	if domain != "LABD" {
		t.Fatalf("domain = %q, want %q", domain, "LABD")
	}
	if user != "user01" {
		t.Fatalf("user = %q, want %q", user, "user01")
	}
}

func TestExtractLookupNameComponents_Offset32Layout(t *testing.T) {
	var req protocol.WinbinddRequest
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[32:], []byte("LABD\x00"))
	copy(req.AgentExtra[32:], []byte("woifnwf\x00"))

	domain, user := extractLookupNameComponents(traceMetadata{}, &req)
	if domain != "LABD" {
		t.Fatalf("domain = %q, want %q", domain, "LABD")
	}
	if user != "woifnwf" {
		t.Fatalf("user = %q, want %q", user, "woifnwf")
	}
}

func TestExtractLookupNameFromAgentExtraField_Offset32Layout(t *testing.T) {
	var req protocol.WinbinddRequest
	copy(req.AgentExtra[32:], []byte("woifnwf\x00"))

	if got := extractLookupNameFromAgentExtraField(&req); got != "woifnwf" {
		t.Fatalf("extractLookupNameFromAgentExtraField() = %q, want %q", got, "woifnwf")
	}
}

func TestExtractRequestTargetName_GetGroupsOffset32Layout(t *testing.T) {
	var req protocol.WinbinddRequest
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[32:], []byte("woifnwf\x00"))

	if got := extractRequestTargetName(traceMetadata{}, &req); got != "woifnwf" {
		t.Fatalf("extractRequestTargetName(traceMetadata{}, ) = %q, want %q", got, "woifnwf")
	}
}

func TestExtractRequestTargetName_PrefersUser40OverUser32(t *testing.T) {
	var req protocol.WinbinddRequest
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[32:], []byte("from32\x00"))
	copy(req.Agent[40:], []byte("from40\x00"))

	if got := extractRequestTargetName(traceMetadata{}, &req); got != "from40" {
		t.Fatalf("extractRequestTargetName(traceMetadata{}, ) = %q, want %q", got, "from40")
	}
}

func TestDiffListEntries(t *testing.T) {
	ref := []string{"A", "B", "B", "C"}
	live := []string{"B", "C", "D", "D"}

	onlyRef, onlyLive := diffListEntries(ref, live)

	wantOnlyRef := []string{"A", "B"}
	wantOnlyLive := []string{"D (x2)"}

	if len(onlyRef) != len(wantOnlyRef) {
		t.Fatalf("len(onlyRef) = %d, want %d (%v)", len(onlyRef), len(wantOnlyRef), onlyRef)
	}
	for i := range wantOnlyRef {
		if onlyRef[i] != wantOnlyRef[i] {
			t.Fatalf("onlyRef[%d] = %q, want %q", i, onlyRef[i], wantOnlyRef[i])
		}
	}

	if len(onlyLive) != len(wantOnlyLive) {
		t.Fatalf("len(onlyLive) = %d, want %d (%v)", len(onlyLive), len(wantOnlyLive), onlyLive)
	}
	for i := range wantOnlyLive {
		if onlyLive[i] != wantOnlyLive[i] {
			t.Fatalf("onlyLive[%d] = %q, want %q", i, onlyLive[i], wantOnlyLive[i])
		}
	}
}

func TestNormalizeListEntries(t *testing.T) {
	entries := []string{"", "  ", "  foo", "bar  ", " baz "}
	got := normalizeListEntries(entries)
	want := []string{"foo", "bar", "baz"}

	if len(got) != len(want) {
		t.Fatalf("len(got) = %d, want %d (%v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestCanonicalizePamAuthEntry(t *testing.T) {
	entry := "S-1-5-21-749-139-949-35830:0x20000007"
	got := canonicalizePamAuthEntry(entry)
	want := "0x00008BF6:0x20000007"
	if got != want {
		t.Fatalf("canonicalizePamAuthEntry() = %q, want %q", got, want)
	}
}

func TestNormalizePamAuthEntriesForDiff_SIDAndRIDEquivalent(t *testing.T) {
	ref := []string{"S-1-5-21-749-139-949-35830:0x20000007"}
	live := []string{"0x00008BF6:0x20000007"}

	onlyRef, onlyLive := diffListEntries(normalizePamAuthEntriesForDiff(ref), normalizePamAuthEntriesForDiff(live))
	if len(onlyRef) != 0 || len(onlyLive) != 0 {
		t.Fatalf("expected equivalent normalized lists, got onlyRef=%v onlyLive=%v", onlyRef, onlyLive)
	}
}
