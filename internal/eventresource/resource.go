// Package eventresource builds the small COFF message-table object consumed by
// Go's Windows linker. It needs no platform SDK or external resource compiler.
package eventresource

import (
	"encoding/binary"
	"errors"
)

// Object contains RT_MESSAGETABLE/1/en-US, with one UTF-16 insertion template
// for each contiguous stable event ID. The relocation fixes its data-entry RVA.
func Object(arch string, first, last uint32) ([]byte, error) {
	machine, relocation, err := coffTarget(arch)
	if err != nil {
		return nil, err
	}
	if first == 0 || last < first || last-first > 32 {
		return nil, errors.New("invalid Windows message ID range")
	}
	data := buildMessageTableData(first, last)
	return wrapCOFFResource(machine, relocation, data), nil
}

func coffTarget(arch string) (uint16, uint16, error) {
	switch arch {
	case "amd64":
		return 0x8664, 3, nil
	case "arm64":
		return 0xaa64, 2, nil
	case "386":
		return 0x14c, 7, nil
	default:
		return 0, 0, errors.New("unsupported Windows resource architecture")
	}
}

func buildMessageTableData(first, last uint32) []byte {
	count := last - first + 1
	// Resource tree (88), MESSAGE_RESOURCE_DATA block (16), and 16-byte
	// aligned MESSAGE_RESOURCE_ENTRY values containing "%1\r\n\0".
	const treeSize = 88
	dataSize := treeSize + 16 + count*16
	data := make([]byte, dataSize)
	put16 := func(offset uint32, value uint16) { binary.LittleEndian.PutUint16(data[offset:], value) }
	put32 := func(offset uint32, value uint32) { binary.LittleEndian.PutUint32(data[offset:], value) }
	for _, offset := range [...]uint32{0, 24, 48} {
		put16(offset+14, 1)
	}
	put32(16, 11) // RT_MESSAGETABLE
	put32(20, 0x80000000|24)
	put32(40, 1)
	put32(44, 0x80000000|48)
	put32(64, 1033)
	put32(68, 72)
	put32(72, treeSize)
	put32(76, dataSize-treeSize)
	put32(80, 1200)
	put32(88, 1)
	put32(92, first)
	put32(96, last)
	put32(100, 16)
	for i := range count {
		offset := 104 + i*16
		put16(offset, 16)
		put16(offset+2, 1)
		textOffset := offset + 4
		for _, character := range [...]uint16{'%', '1', '\r', '\n', 0} {
			put16(textOffset, character)
			textOffset += 2
		}
	}
	return data
}

func wrapCOFFResource(machine, relocation uint16, data []byte) []byte {
	const sectionOffset = 60
	dataSize := uint32(len(data)) //nolint:gosec // Message table data is bounded by <= 33 entries.
	relocationOffset := sectionOffset + dataSize
	symbolOffset := relocationOffset + 10
	result := make([]byte, symbolOffset+18+4)
	le := binary.LittleEndian
	le.PutUint16(result, machine)
	le.PutUint16(result[2:], 1)
	le.PutUint32(result[8:], symbolOffset)
	le.PutUint32(result[12:], 1)
	copy(result[20:], ".rsrc")
	le.PutUint32(result[36:], dataSize)
	le.PutUint32(result[40:], sectionOffset)
	le.PutUint32(result[44:], relocationOffset)
	le.PutUint16(result[52:], 1)
	le.PutUint32(result[56:], 0x40000040)
	copy(result[sectionOffset:], data)
	le.PutUint32(result[relocationOffset:], 72)
	le.PutUint16(result[relocationOffset+8:], relocation)
	copy(result[symbolOffset:], ".rsrc")
	le.PutUint16(result[symbolOffset+12:], 1)
	result[symbolOffset+16] = 3               // static section symbol
	le.PutUint32(result[symbolOffset+18:], 4) // empty COFF string table
	return result
}
