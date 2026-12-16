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
	polHeaderSize    = 8
	polVersion1      = 1
	polOpenBracket   = uint16(0x005B)
	polCloseBracket  = uint16(0x005D)
	polSemicolon     = uint16(0x003B)
	polUTF16UnitSize = 2
	polUint32Size    = 4
	polUint64Size    = 8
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

// ParseRegistryPOL decodes a binary [MS-GPREG] Registry.pol file into
// [RegistrySetting] entries for the given scope ([ScopeComputer] or [ScopeUser]).
func ParseRegistryPOL(data []byte, scope string) []RegistrySetting {
	if len(data) < polHeaderSize || string(data[:4]) != "PReg" {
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
		Action:    "Set",
		Scope:     scope,
	}, offset, true
}

func readPOLUTF16String(b []byte, start int) (string, int) {
	i := start
	var u16s []uint16
	for i+1 < len(b) {
		code := binary.LittleEndian.Uint16(b[i : i+2])
		i += 2
		if code == 0 || code == polSemicolon || code == polCloseBracket {
			break
		}
		u16s = append(u16s, code)
	}
	return string(utf16.Decode(u16s)), i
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
		return "REG_SZ", decodeUTF16LE(valBytes)
	case RegExpandSZ:
		return "REG_EXPAND_SZ", decodeUTF16LE(valBytes)
	case RegBinary:
		return "REG_BINARY", fmt.Sprintf("%x", valBytes)
	case RegDWORD:
		if len(valBytes) >= polUint32Size {
			return "REG_DWORD", strconv.FormatUint(uint64(binary.LittleEndian.Uint32(valBytes)), decimalBase)
		}
		return "REG_DWORD", fmt.Sprintf("%x", valBytes)
	case RegMultiSZ:
		return "REG_MULTI_SZ", decodeUTF16LE(valBytes)
	case RegQWORD:
		if len(valBytes) >= polUint64Size {
			return "REG_QWORD", strconv.FormatUint(binary.LittleEndian.Uint64(valBytes), decimalBase)
		}
		return "REG_QWORD", fmt.Sprintf("%x", valBytes)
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
	copy(out[:4], "PReg")
	binary.LittleEndian.PutUint32(out[4:8], polVersion1)

	for _, setting := range settings {
		regType, valBytes, err := encodePOLValue(setting.Type, setting.ValueData)
		if err != nil {
			return nil, fmt.Errorf("encode Registry.pol entry %q\\%q: %w", setting.Key, setting.ValueName, err)
		}
		if len(valBytes) > math.MaxUint32 {
			return nil, fmt.Errorf("%w: Registry.pol value exceeds uint32 length", ErrMalformed)
		}
		out = appendPOLUint16(out, polOpenBracket)
		out = appendPOLUTF16Z(out, setting.Key)
		out = appendPOLUint16(out, polSemicolon)
		out = appendPOLUTF16Z(out, setting.ValueName)
		out = appendPOLUint16(out, polSemicolon)
		out = binary.LittleEndian.AppendUint32(out, regType)
		out = appendPOLUint16(out, polSemicolon)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(valBytes))) //nolint:gosec // Bounded by math.MaxUint32 above.
		out = appendPOLUint16(out, polSemicolon)
		out = append(out, valBytes...)
		out = appendPOLUint16(out, polCloseBracket)
	}
	return out, nil
}

func encodePOLValue(typeName, valueData string) (uint32, []byte, error) {
	switch strings.ToUpper(strings.TrimSpace(typeName)) {
	case "", "REG_SZ":
		return RegSZ, encodeUTF16LEZ(valueData), nil
	case "REG_EXPAND_SZ":
		return RegExpandSZ, encodeUTF16LEZ(valueData), nil
	case "REG_MULTI_SZ":
		return RegMultiSZ, encodeUTF16LEZ(valueData), nil
	case "REG_BINARY":
		raw, err := hex.DecodeString(strings.TrimSpace(valueData))
		if err != nil {
			return 0, nil, fmt.Errorf("invalid REG_BINARY hex: %w", err)
		}
		return RegBinary, raw, nil
	case "REG_DWORD":
		num, err := strconv.ParseUint(strings.TrimSpace(valueData), decimalBase, uint32BitSize)
		if err != nil {
			return 0, nil, fmt.Errorf("invalid REG_DWORD value: %w", err)
		}
		return RegDWORD, binary.LittleEndian.AppendUint32(nil, uint32(num)), nil
	case "REG_QWORD":
		num, err := strconv.ParseUint(strings.TrimSpace(valueData), decimalBase, 64)
		if err != nil {
			return 0, nil, fmt.Errorf("invalid REG_QWORD value: %w", err)
		}
		return RegQWORD, binary.LittleEndian.AppendUint64(nil, num), nil
	default:
		return 0, nil, fmt.Errorf("%w: unsupported registry type %q", ErrMalformed, typeName)
	}
}

func appendPOLUint16(dst []byte, v uint16) []byte {
	return binary.LittleEndian.AppendUint16(dst, v)
}

func appendPOLUTF16Z(dst []byte, s string) []byte {
	for _, u := range utf16.Encode([]rune(s)) {
		dst = binary.LittleEndian.AppendUint16(dst, u)
	}
	return binary.LittleEndian.AppendUint16(dst, 0)
}

func encodeUTF16LEZ(s string) []byte {
	return appendPOLUTF16Z(nil, s)
}

func decodeUTF16LE(b []byte) string {
	if len(b) < polUTF16UnitSize {
		return ""
	}
	u16s := make([]uint16, len(b)/polUTF16UnitSize)
	for i := range u16s {
		u16s[i] = binary.LittleEndian.Uint16(b[i*polUTF16UnitSize : i*polUTF16UnitSize+polUTF16UnitSize])
	}
	for len(u16s) > 0 && u16s[len(u16s)-1] == 0 {
		u16s = u16s[:len(u16s)-1]
	}
	return string(utf16.Decode(u16s))
}
