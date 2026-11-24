package eventresource

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"testing"
)

func TestReproducibleMessageObjects(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64", "386"} {
		object, err := Object(arch, 1000, 1003)
		if err != nil {
			t.Fatal(err)
		}
		repeated, err := Object(arch, 1000, 1003)
		if err != nil || !bytes.Equal(object, repeated) {
			t.Fatal("non-reproducible resource")
		}
		file, err := pe.NewFile(bytes.NewReader(object))
		if err != nil {
			t.Fatal(err)
		}
		data, err := file.Sections[0].Data()
		if err != nil || file.Sections[0].Name != ".rsrc" || len(file.Sections[0].Relocs) != 1 ||
			file.Sections[0].Relocs[0].VirtualAddress != 72 || binary.LittleEndian.Uint32(data[92:]) != 1000 ||
			binary.LittleEndian.Uint32(data[96:]) != 1003 {
			t.Fatal("invalid message resource tree/relocation", err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
