package protocol

import "testing"

func TestNativeCommandVersionShiftsAndSupport(t *testing.T) {
	for _, test := range []struct {
		version   int
		raw       uint32
		name      string
		supported bool
	}{
		{31, 0, "INTERFACE_VERSION", true},
		{31, 23, "LOOKUPRIDS", true},
		{31, 29, "CHECK_MACHACC", false},
		{31, 43, "NETBIOS_NAME", true},
		{32, 43, "NETBIOS_NAME", true},
		{33, 42, "NETBIOS_NAME", true},
		{31, 47, "GETSIDALIASES", true},
		{32, 47, "GETSIDALIASES", true},
		{33, 46, "GETSIDALIASES", true},
		{31, 48, "INIT_CONNECTION", false},
		{32, 48, "DUAL_SID2UID", false},
		{33, 47, "DUAL_SID2UID", false},
		{31, 14, "PAM_AUTH_CRAP", false},
		{32, 27, "ALLOCATE_UID", false},
		{33, 28, "ALLOCATE_GID", false},
	} {
		info, found := NativeCommand(test.version, test.raw)
		if !found || info.Name != test.name || info.Supported != test.supported {
			t.Fatalf("v%d raw%d: %+v found=%v", test.version, test.raw, info, found)
		}
	}
	if _, found := NativeCommand(33, ^uint32(0)); found {
		t.Fatal("unknown opcode accepted")
	}
	if _, err := NativeCommands(34); err == nil {
		t.Fatal("unknown version accepted")
	}
}

func TestNativeCommandsMatchesLookupAndReturnsIndependentTables(t *testing.T) {
	for _, version := range []int{31, 32, 33} {
		commands, err := NativeCommands(version)
		if err != nil {
			t.Fatal(err)
		}
		for i, entry := range commands {
			got, ok := NativeCommand(version, uint32(i))
			if !ok || got != entry || entry.Name == "" {
				t.Fatalf("v%d raw%d: lookup=%+v found=%v, table=%+v", version, i, got, ok, entry)
			}
		}
		commands[0] = CommandInfo{}
		next, err := NativeCommands(version)
		if err != nil || len(next) == 0 || next[0].Name != "INTERFACE_VERSION" {
			t.Fatalf("v%d: mutation affected next command table: %v", version, err)
		}
	}
}

func TestResolveNativeAndCompatibilityProfiles(t *testing.T) {
	for _, test := range []struct {
		length, raw uint32
		name        string
	}{
		{0, 8, "PAM_AUTH"},
		{2136, 8, "ENDPWENT"},
		{0, 13, "LOOKUPNAME"},
		{2136, 13, "PAM_AUTH"},
		{0, 23, "MACHINE_METADATA"},
		{2136, 23, "LOOKUPRIDS"},
		{0, 49, "GETPWSID"},
		{2136, 49, "DUAL_SIDS2XIDS"},
	} {
		info, err := ResolveCommand(33, &WinbinddRequest{Length: test.length, Cmd: test.raw})
		if err != nil || info.Name != test.name {
			t.Fatalf("%+v: %+v %v", test, info, err)
		}
	}
	if _, err := ResolveCommand(33, nil); err == nil {
		t.Fatal("nil request accepted")
	}
}
