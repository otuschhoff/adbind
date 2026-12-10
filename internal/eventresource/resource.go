// Package eventresource builds the small COFF message-table object consumed by
// Go's Windows linker. It needs no platform SDK or external resource compiler.
package eventresource

import (
	"encoding/binary"
	"errors"
)

const (
	coffMachineAMD64 uint16 = 0x8664
	coffMachineARM64 uint16 = 0xaa64
	coffMachine386   uint16 = 0x14c

	coffRelocAddr32NBAMD64 uint16 = 3
	coffRelocAddr32NBARM64 uint16 = 2
	coffRelocAddr32NB386   uint16 = 7

	maxMessageIDSpan = 32

	rsrcTreeSize         = 88
	rsrcDirEntryStride   = 24
	rsrcDirIDCountOffset = 14
	rsrcDirSubdirFlag    = 0x80000000
	rsrcTypeMessageTable = 11
	rsrcLangENUS         = 1033
	rsrcDataEntryOffset  = 72
	rsrcCodePageUTF16LE  = 1200

	msgBlockHeaderSize  = 16
	msgEntrySize        = 16
	msgEntryFlagsUTF16  = 1
	msgEntryTextOffset  = 4
	utf16CharByteSize   = 2
	msgEntriesStart     = rsrcTreeSize + msgBlockHeaderSize
	coffSectionOffset   = 60
	coffRelocationSize  = 10
	coffSymbolSize      = 18
	coffStringTableSize = 4
	coffSectionFlags    = 0x40000040
	coffSymStorageClass = 3
)

// Object contains RT_MESSAGETABLE/1/en-US, with one UTF-16 insertion template
// for each contiguous stable event ID. The relocation fixes its data-entry RVA.
func Object(arch string, first, last uint32) ([]byte, error) {
	machine, relocation, err := coffTarget(arch)
	if err != nil {
		return nil, err
	}
	if first == 0 || last < first || last-first > maxMessageIDSpan {
		return nil, errors.New("invalid Windows message ID range")
	}
	data := buildMessageTableData(first, last)
	return wrapCOFFResource(machine, relocation, data), nil
}

func coffTarget(arch string) (uint16, uint16, error) {
	switch arch {
	case "amd64":
		return coffMachineAMD64, coffRelocAddr32NBAMD64, nil
	case "arm64":
		return coffMachineARM64, coffRelocAddr32NBARM64, nil
	case "386":
		return coffMachine386, coffRelocAddr32NB386, nil
	default:
		return 0, 0, errors.New("unsupported Windows resource architecture")
	}
}

func buildMessageTableData(first, last uint32) []byte {
	count := last - first + 1
	// Resource tree (88), MESSAGE_RESOURCE_DATA block (16), and 16-byte
	// aligned MESSAGE_RESOURCE_ENTRY values containing "%1\r\n\0".
	dataSize := rsrcTreeSize + msgBlockHeaderSize + count*msgEntrySize
	data := make([]byte, dataSize)
	put16 := func(offset uint32, value uint16) { binary.LittleEndian.PutUint16(data[offset:], value) }
	put32 := func(offset uint32, value uint32) { binary.LittleEndian.PutUint32(data[offset:], value) }
	for _, offset := range [...]uint32{0, rsrcDirEntryStride, rsrcDirEntryStride * 2} {
		put16(offset+rsrcDirIDCountOffset, 1)
	}
	const (
		offTypeID       = 16
		offTypeSubdir   = 20
		offNameID       = 40
		offNameSubdir   = 44
		offLangID       = 64
		offLangData     = 68
		offDataRVA      = rsrcDataEntryOffset
		offDataSize     = rsrcDataEntryOffset + 4
		offDataCodePage = rsrcDataEntryOffset + 8
		offBlockCount   = rsrcTreeSize
		offBlockLowID   = rsrcTreeSize + 4
		offBlockHighID  = rsrcTreeSize + 8
		offBlockOffset  = rsrcTreeSize + 12
	)
	put32(offTypeID, rsrcTypeMessageTable)
	put32(offTypeSubdir, rsrcDirSubdirFlag|rsrcDirEntryStride)
	put32(offNameID, 1)
	put32(offNameSubdir, rsrcDirSubdirFlag|(rsrcDirEntryStride*2))
	put32(offLangID, rsrcLangENUS)
	put32(offLangData, rsrcDataEntryOffset)
	put32(offDataRVA, rsrcTreeSize)
	put32(offDataSize, dataSize-rsrcTreeSize)
	put32(offDataCodePage, rsrcCodePageUTF16LE)
	put32(offBlockCount, 1)
	put32(offBlockLowID, first)
	put32(offBlockHighID, last)
	put32(offBlockOffset, msgBlockHeaderSize)
	for i := range count {
		offset := msgEntriesStart + i*msgEntrySize
		put16(offset, msgEntrySize)
		put16(offset+utf16CharByteSize, msgEntryFlagsUTF16)
		textOffset := offset + msgEntryTextOffset
		for _, character := range [...]uint16{'%', '1', '\r', '\n', 0} {
			put16(textOffset, character)
			textOffset += utf16CharByteSize
		}
	}
	return data
}

func wrapCOFFResource(machine, relocation uint16, data []byte) []byte {
	const (
		offNumSections   = 2
		offSymTablePtr   = 8
		offNumSymbols    = 12
		offSecName       = 20
		offSecRawSize    = 36
		offSecRawPtr     = 40
		offSecRelocPtr   = 44
		offSecNumRelocs  = 52
		offSecFlags      = 56
		offRelocType     = 8
		offSymSecNum     = 12
		offSymClass      = 16
		offStringTabSize = coffSymbolSize
	)
	dataSize := uint32(len(data)) //nolint:gosec // Message table data is bounded by <= 33 entries.
	relocationOffset := coffSectionOffset + dataSize
	symbolOffset := relocationOffset + coffRelocationSize
	result := make([]byte, symbolOffset+coffSymbolSize+coffStringTableSize)
	le := binary.LittleEndian
	le.PutUint16(result, machine)
	le.PutUint16(result[offNumSections:], 1)
	le.PutUint32(result[offSymTablePtr:], symbolOffset)
	le.PutUint32(result[offNumSymbols:], 1)
	copy(result[offSecName:], ".rsrc")
	le.PutUint32(result[offSecRawSize:], dataSize)
	le.PutUint32(result[offSecRawPtr:], coffSectionOffset)
	le.PutUint32(result[offSecRelocPtr:], relocationOffset)
	le.PutUint16(result[offSecNumRelocs:], 1)
	le.PutUint32(result[offSecFlags:], coffSectionFlags)
	copy(result[coffSectionOffset:], data)
	le.PutUint32(result[relocationOffset:], rsrcDataEntryOffset)
	le.PutUint16(result[relocationOffset+offRelocType:], relocation)
	copy(result[symbolOffset:], ".rsrc")
	le.PutUint16(result[symbolOffset+offSymSecNum:], 1)
	result[symbolOffset+offSymClass] = coffSymStorageClass
	le.PutUint32(result[symbolOffset+offStringTabSize:], coffStringTableSize)
	return result
}
