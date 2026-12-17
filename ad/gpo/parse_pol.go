package gpo

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	polHeaderSize      = 8
	polHeaderSignature = "PReg"
	polVersion1        = 1
	polOpenBracket     = uint16(0x005B)
	polCloseBracket    = uint16(0x005D)
	polSemicolon       = uint16(0x003B)
	polUTF16UnitSize   = 2
	polUint32Size      = 4
	polUint64Size      = 8
	uint64BitSize      = 64
	polDefaultAction   = "Set"
)

// Windows Registry value type constants ([MS-GPREG] §2.2.1).
const (
	RegSZ       uint32 = 1
	RegExpandSZ uint32 = 2
	RegBinary   uint32 = 3
	RegDWORD    uint32 = 4
	RegMultiSZ  uint32 = 7
	RegQWORD    uint32 = 11
)

// Registry value type names used in [RegistrySetting.Type].
const (
	RegTypeSZ       = "REG_SZ"
	RegTypeExpandSZ = "REG_EXPAND_SZ"
	RegTypeBinary   = "REG_BINARY"
	RegTypeDWORD    = "REG_DWORD"
	RegTypeMultiSZ  = "REG_MULTI_SZ"
	RegTypeQWORD    = "REG_QWORD"
)

// ParseRegistryPOL decodes a binary [MS-GPREG] Registry.pol file into
// [RegistrySetting] entries for the given scope ([ScopeComputer] or [ScopeUser]).
func ParseRegistryPOL(data []byte, scope string) []RegistrySetting {
	if len(data) < polHeaderSize || string(data[:4]) != polHeaderSignature {
		return nil
	}
	offset := polHeaderSize
	var settings []RegistrySetting
	hive := defaultHiveForScope(scope)

	for offset+polUTF16UnitSize <= len(data) {
		code := binary.LittleEndian.Uint16(data[offset : offset+polUTF16UnitSize])
		if code != polOpenBracket {
			offset += polUTF16UnitSize
			continue
		}
		setting, nextOffset, ok := parsePOLRecord(data, offset+polUTF16UnitSize, hive, scope)
		if !ok {
			break
		}
		settings = append(settings, setting)
		offset = nextOffset
	}
	return settings
}

func parsePOLRecord(data []byte, offset int, hive, scope string) (RegistrySetting, int, bool) {
	key, offset := readPOLUTF16String(data, offset)
	offset = skipPOLDelimiter(data, offset, polSemicolon)
	valName, offset := readPOLUTF16String(data, offset)
	offset = skipPOLDelimiter(data, offset, polSemicolon)

	if offset+polUint32Size > len(data) {
		return RegistrySetting{}, offset, false
	}
	regType := binary.LittleEndian.Uint32(data[offset : offset+polUint32Size])
	offset = skipPOLDelimiter(data, offset+polUint32Size, polSemicolon)

	if offset+polUint32Size > len(data) {
		return RegistrySetting{}, offset, false
	}
	valSize := binary.LittleEndian.Uint32(data[offset : offset+polUint32Size])
	offset = skipPOLDelimiter(data, offset+polUint32Size, polSemicolon)

	remaining := len(data) - offset
	if remaining < 0 || int64(valSize) > int64(remaining) {
		return RegistrySetting{}, offset, false
	}
	valBytes := data[offset : offset+int(valSize)]
	offset = skipPOLDelimiter(data, offset+int(valSize), polCloseBracket)

	typeName, valStr := formatPOLValue(regType, valBytes)
	return RegistrySetting{
		Key:       key,
		ValueName: valName,
		ValueData: valStr,
		Type:      typeName,
		Hive:      hive,
		Action:    polDefaultAction,
		Scope:     scope,
	}, offset, true
}

func readPOLUTF16String(b []byte, start int) (string, int) {
	end := start
	next := start
	for end+polUTF16UnitSize <= len(b) {
		code := binary.LittleEndian.Uint16(b[end : end+polUTF16UnitSize])
		next = end + polUTF16UnitSize
		if code == 0 || code == polSemicolon || code == polCloseBracket {
			break
		}
		end = next
	}
	if end == start {
		return "", next
	}
	n := (end - start) / polUTF16UnitSize
	u16s := make([]uint16, n)
	for i := range n {
		off := start + i*polUTF16UnitSize
		u16s[i] = binary.LittleEndian.Uint16(b[off : off+polUTF16UnitSize])
	}
	return string(utf16.Decode(u16s)), next
}

func skipPOLDelimiter(data []byte, offset int, want uint16) int {
	if offset+polUTF16UnitSize <= len(data) && binary.LittleEndian.Uint16(data[offset:offset+polUTF16UnitSize]) == want {
		return offset + polUTF16UnitSize
	}
	return offset
}

func formatPOLValue(regType uint32, valBytes []byte) (string, string) {
	switch regType {
	case RegSZ:
		return RegTypeSZ, decodeUTF16LE(valBytes)
	case RegExpandSZ:
		return RegTypeExpandSZ, decodeUTF16LE(valBytes)
	case RegBinary:
		return RegTypeBinary, fmt.Sprintf("%x", valBytes)
	case RegDWORD:
		if len(valBytes) >= polUint32Size {
			return RegTypeDWORD, strconv.FormatUint(uint64(binary.LittleEndian.Uint32(valBytes)), decimalBase)
		}
		return RegTypeDWORD, fmt.Sprintf("%x", valBytes)
	case RegMultiSZ:
		return RegTypeMultiSZ, strings.ReplaceAll(decodeUTF16LE(valBytes), "\x00", "\n")
	case RegQWORD:
		if len(valBytes) >= polUint64Size {
			return RegTypeQWORD, strconv.FormatUint(binary.LittleEndian.Uint64(valBytes), decimalBase)
		}
		return RegTypeQWORD, fmt.Sprintf("%x", valBytes)
	default:
		valStr := decodeUTF16LE(valBytes)
		if valStr == "" {
			valStr = fmt.Sprintf("%x", valBytes)
		}
		return fmt.Sprintf("TYPE_%d", regType), valStr
	}
}

// EncodeRegistryPOL serializes [RegistrySetting] entries into the binary
// [MS-GPREG] Registry.pol wire format (PReg header + UTF-16LE records).
func EncodeRegistryPOL(settings []RegistrySetting) ([]byte, error) {
	out := make([]byte, polHeaderSize)
	copy(out[:4], polHeaderSignature)
	binary.LittleEndian.PutUint32(out[4:8], polVersion1)

	for _, setting := range settings {
		if strings.ContainsRune(setting.Key, 0) || strings.ContainsRune(setting.ValueName, 0) {
			return nil, fmt.Errorf("%w: Registry.pol key and valueName must not contain NUL", ErrMalformed)
		}
		regType, valBytes, err := encodePOLValue(setting.Type, setting.ValueData)
		if err != nil {
			return nil, fmt.Errorf("encode Registry.pol entry %q\\%q: %w", setting.Key, setting.ValueName, err)
		}
		if len(valBytes) > math.MaxUint32 {
			return nil, fmt.Errorf("%w: Registry.pol value exceeds uint32 length", ErrMalformed)
		}
		out = binary.LittleEndian.AppendUint16(out, polOpenBracket)
		out = appendPOLUTF16Z(out, setting.Key)
		out = binary.LittleEndian.AppendUint16(out, polSemicolon)
		out = appendPOLUTF16Z(out, setting.ValueName)
		out = binary.LittleEndian.AppendUint16(out, polSemicolon)
		out = binary.LittleEndian.AppendUint32(out, regType)
		out = binary.LittleEndian.AppendUint16(out, polSemicolon)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(valBytes))) //nolint:gosec // Bounded by math.MaxUint32 above.
		out = binary.LittleEndian.AppendUint16(out, polSemicolon)
		out = append(out, valBytes...)
		out = binary.LittleEndian.AppendUint16(out, polCloseBracket)
	}
	return out, nil
}

func encodePOLValue(typeName, valueData string) (uint32, []byte, error) {
	switch strings.ToUpper(strings.TrimSpace(typeName)) {
	case "", RegTypeSZ:
		return RegSZ, appendPOLUTF16Z(nil, valueData), nil
	case RegTypeExpandSZ:
		return RegExpandSZ, appendPOLUTF16Z(nil, valueData), nil
	case RegTypeMultiSZ:
		return RegMultiSZ, encodePOLMultiSZ(valueData), nil
	case RegTypeBinary:
		raw, err := hex.DecodeString(strings.TrimSpace(valueData))
		if err != nil {
			return 0, nil, fmt.Errorf("invalid REG_BINARY hex: %w", err)
		}
		return RegBinary, raw, nil
	case RegTypeDWORD:
		num, err := strconv.ParseUint(strings.TrimSpace(valueData), decimalBase, uint32BitSize)
		if err != nil {
			return 0, nil, fmt.Errorf("invalid REG_DWORD value: %w", err)
		}
		return RegDWORD, binary.LittleEndian.AppendUint32(nil, uint32(num)), nil
	case RegTypeQWORD:
		num, err := strconv.ParseUint(strings.TrimSpace(valueData), decimalBase, uint64BitSize)
		if err != nil {
			return 0, nil, fmt.Errorf("invalid REG_QWORD value: %w", err)
		}
		return RegQWORD, binary.LittleEndian.AppendUint64(nil, num), nil
	default:
		return 0, nil, fmt.Errorf("%w: unsupported registry type %q", ErrMalformed, typeName)
	}
}

func encodePOLMultiSZ(valueData string) []byte {
	var out []byte
	for part := range strings.SplitSeq(valueData, "\n") {
		out = appendPOLUTF16Z(out, part)
	}
	return binary.LittleEndian.AppendUint16(out, 0)
}

func appendPOLUTF16Z(dst []byte, s string) []byte {
	for _, r := range s {
		r1, r2 := utf16.EncodeRune(r)
		if r1 == '\uFFFD' && r2 == '\uFFFD' {
			dst = binary.LittleEndian.AppendUint16(dst, uint16(r)) //nolint:gosec // Non-surrogate BMP rune fits in uint16.
			continue
		}
		dst = binary.LittleEndian.AppendUint16(dst, uint16(r1)) //nolint:gosec // UTF-16 surrogate fits in uint16.
		dst = binary.LittleEndian.AppendUint16(dst, uint16(r2)) //nolint:gosec // UTF-16 surrogate fits in uint16.
	}
	return binary.LittleEndian.AppendUint16(dst, 0)
}

func decodeUTF16LE(b []byte) string {
	return decodeUTF16WithOrder(b, binary.LittleEndian)
}
