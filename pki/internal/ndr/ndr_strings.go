package ndr

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf16"
)

func MultiSzLen(s []string) uint64 {
	l := uint64(len(s)) + 1
	for i := range s {
		l += UTF16Len(s[i])
	}
	return l
}

// UTF16NLen function ...
func UTF16NLen(s string) uint64 {
	var length uint64
	for _, r := range s {
		if r == 0 {
			return length + 1
		}
		if r >= 0x10000 {
			length += 2
			continue
		}
		length++
	}
	return length + 1
}

func UTF16Len(s string) uint64 {
	var length uint64
	for _, r := range s {
		if r >= 0x10000 {
			length += 2
			continue
		}
		length++
	}
	return length
}

const maxNDRStringBytes = 16 << 20

func CharLen(s string) uint64 {
	return uint64(len(s))
}

func CharNLen(s string) uint64 {
	if idx := strings.IndexByte(s, 0); idx >= 0 {
		return uint64(idx) + 1
	}
	return uint64(len(s)) + 1
}

func WriteCharNString(ctx context.Context, w Writer, s string) error {
	s, _, _ = strings.Cut(s, ZeroString)
	l := uint64(len(s)) + 1

	if err := w.WriteSize(l); err != nil {
		return err
	}
	if err := w.WriteSize(uint64(0)); err != nil {
		return err
	}
	if err := w.WriteSize(l); err != nil {
		return err
	}

	for i := range len(s) {
		if err := w.WriteData(s[i]); err != nil {
			return err
		}
	}

	return w.WriteData(uint8(0))
}

// ReadCharNString reads a null-terminated conformant varying char string.
func ReadCharNString(ctx context.Context, r Reader, s *string) error {
	sz := uint64(0)

	// max_count.
	if err := r.ReadSize(&sz); err != nil {
		return err
	}
	// offset.
	if err := r.ReadSize(&sz); err != nil {
		return err
	}
	// actual_count.
	if err := r.ReadSize(&sz); err != nil {
		return err
	}

	if sz > uint64(r.Len()) || sz > maxNDRStringBytes {
		return fmt.Errorf("buffer overflow for size %d of string", sz)
	}

	buf := make([]byte, sz)

	for i := range buf {
		if err := r.ReadData(&buf[i]); err != nil {
			return err
		}
	}

	*s = strings.TrimRight(string(buf), ZeroString)

	return nil
}

func WriteCharString(ctx context.Context, w Writer, s string) error {
	l := CharLen(s)

	if err := w.WriteSize(l); err != nil {
		return err
	}
	if err := w.WriteSize(uint64(0)); err != nil {
		return err
	}
	if err := w.WriteSize(l); err != nil {
		return err
	}

	for i := range len(s) {
		if err := w.WriteData(s[i]); err != nil {
			return err
		}
	}

	return nil
}

// ReadCharString reads a conformant varying char string.
func ReadCharString(ctx context.Context, r Reader, s *string) error {
	sz := uint64(0)

	// max_count.
	if err := r.ReadSize(&sz); err != nil {
		return err
	}
	// offset.
	if err := r.ReadSize(&sz); err != nil {
		return err
	}
	// actual_count.
	if err := r.ReadSize(&sz); err != nil {
		return err
	}

	if sz > uint64(r.Len()) || sz > maxNDRStringBytes {
		return fmt.Errorf("buffer overflow for size %d of string", sz)
	}

	buf := make([]byte, sz)

	for i := range buf {
		if err := r.ReadData(&buf[i]); err != nil {
			return err
		}
	}

	*s = string(buf)

	return nil
}

func writeUTF16CodeUnits(w Writer, s string) error {
	for _, r := range s {
		if r < 0x10000 {
			if err := w.WriteData(uint16(r)); err != nil {
				return err
			}
			continue
		}
		r1, r2 := utf16.EncodeRune(r)
		if err := w.WriteData(uint16(r1)); err != nil {
			return err
		}
		if err := w.WriteData(uint16(r2)); err != nil {
			return err
		}
	}
	return nil
}

func WriteUTF16String(ctx context.Context, w Writer, s string) error {
	l := UTF16Len(s)

	if err := w.WriteSize(l); err != nil {
		return err
	}
	if err := w.WriteSize(uint64(0)); err != nil {
		return err
	}
	if err := w.WriteSize(l); err != nil {
		return err
	}

	return writeUTF16CodeUnits(w, s)
}

// ReadUTF16String reads a conformant varying UTF-16 string.
func ReadUTF16String(ctx context.Context, r Reader, s *string) error {
	sz := uint64(0)

	// max_count.
	if err := r.ReadSize(&sz); err != nil {
		return err
	}
	// offset.
	if err := r.ReadSize(&sz); err != nil {
		return err
	}
	// actual_count.
	if err := r.ReadSize(&sz); err != nil {
		return err
	}

	if sz > maxNDRStringBytes/2 || sz*2 > uint64(r.Len()) {
		return fmt.Errorf("buffer overflow for size %d of string", sz)
	}

	buf := make([]uint16, sz)

	for i := range buf {
		if err := r.ReadData(&buf[i]); err != nil {
			return err
		}
	}

	*s = string(utf16.Decode(buf))

	return nil
}

// WriteUTF16NString writes a null-terminated conformant varying UTF-16 string.
func WriteUTF16NString(ctx context.Context, w Writer, s string) error {
	l := UTF16NLen(s)

	if err := w.WriteSize(l); err != nil {
		return err
	}
	if err := w.WriteSize(uint64(0)); err != nil {
		return err
	}
	if err := w.WriteSize(l); err != nil {
		return err
	}

	s, _, _ = strings.Cut(s, ZeroString)
	if err := writeUTF16CodeUnits(w, s); err != nil {
		return err
	}

	return w.WriteData(uint16(0))
}

// ReadUTF16NString reads a null-terminated conformant varying UTF-16 string.
func ReadUTF16NString(ctx context.Context, r Reader, s *string) error {
	sz := uint64(0)

	// max_count.
	if err := r.ReadSize(&sz); err != nil {
		return err
	}
	// offset.
	if err := r.ReadSize(&sz); err != nil {
		return err
	}
	// actual_count.
	if err := r.ReadSize(&sz); err != nil {
		return err
	}

	if sz > maxNDRStringBytes/2 || sz*2 > uint64(r.Len()) {
		return fmt.Errorf("buffer overflow for size %d of string", sz)
	}

	buf := make([]uint16, sz)

	for i := range buf {
		if err := r.ReadData(&buf[i]); err != nil {
			return err
		}
	}

	*s = strings.TrimRight(string(utf16.Decode(buf)), ZeroString)

	return nil
}

func ReadUTF16NStringNoSize(ctx context.Context, r Reader, s *string) error {
	buf := make([]uint16, 0)
	for {
		if len(buf) >= maxNDRStringBytes/2 {
			return fmt.Errorf("buffer overflow for uncounted UTF-16 string (%d code units)", len(buf))
		}
		var chr uint16
		if err := r.ReadData(&chr); err != nil {
			return err
		}
		if chr == 0x0000 {
			break
		}
		buf = append(buf, chr)
	}

	*s = strings.TrimRight(string(utf16.Decode(buf)), ZeroString)

	return nil
}
