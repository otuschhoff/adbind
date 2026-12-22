// Package kdcforward implements the daemon's bounded Kerberos forwarding.
// It does not own credentials, topology, or listener generations.
package kdcforward

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"

	"github.com/otuschhoff/gokrb5/v9/messages"
)

// MaxFrame bounds the Kerberos TCP payload, excluding its length prefix.
const MaxFrame = 1 << 20

// ExtractRealm identifies an AS or TGS request and normalizes its realm.
func ExtractRealm(payload []byte) (string, string, error) {
	if len(payload) == 0 {
		return "", "", errors.New("empty kerberos payload")
	}
	var asReq messages.ASReq
	if err := asReq.Unmarshal(payload); err == nil {
		if realm := strings.ToUpper(strings.TrimSpace(asReq.ReqBody.Realm)); realm != "" {
			return realm, "AS-REQ", nil
		}
	}
	var tgsReq messages.TGSReq
	if err := tgsReq.Unmarshal(payload); err == nil {
		if realm := strings.ToUpper(strings.TrimSpace(tgsReq.ReqBody.Realm)); realm != "" {
			return realm, "TGS-REQ", nil
		}
	}
	return "", "", errors.New("unsupported kerberos request type or missing realm")
}

// ReadFrame preserves short-read and EOF identity for the listener.
func ReadFrame(reader io.Reader) ([]byte, error) {
	if reader == nil {
		return nil, errors.New("kerberos frame reader is nil")
	}
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err //nolint:wrapcheck // Preserve frame reader errors.
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > MaxFrame {
		return nil, errors.New("invalid kerberos tcp frame length")
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, err //nolint:wrapcheck // Preserve frame reader errors.
	}
	return payload, nil
}

// WriteFrame writes a bounded frame in one write.
func WriteFrame(writer io.Writer, payload []byte) error {
	if writer == nil {
		return errors.New("kerberos frame writer is nil")
	}
	size := len(payload)
	if size == 0 {
		return errors.New("empty kerberos payload")
	}
	if size > MaxFrame {
		return errors.New("kerberos tcp frame exceeds maximum length")
	}
	if tcp, ok := writer.(*net.TCPConn); ok {
		if tcp == nil {
			return errors.New("kerberos frame writer is nil")
		}
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], uint32(size))
		bufs := net.Buffers{header[:], payload}
		total := int64(len(header) + size)
		written, err := bufs.WriteTo(tcp)
		if err == nil && written != total {
			return io.ErrShortWrite
		}
		return err //nolint:wrapcheck // Preserve the socket error for classification.
	}
	frame := make([]byte, 4+size)
	binary.BigEndian.PutUint32(frame[:4], uint32(size))
	copy(frame[4:], payload)
	n, err := writer.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err //nolint:wrapcheck // Preserve the socket error for classification.
}
