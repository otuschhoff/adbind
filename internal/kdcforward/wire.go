// Package kdcforward implements the daemon's bounded Kerberos forwarding.
// It does not own credentials, topology, or listener generations.
package kdcforward

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"

	"github.com/otuschhoff/gokrb5/v9/iana/asnapptag"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

// MaxFrame bounds the Kerberos TCP payload, excluding its length prefix.
const MaxFrame = 1 << 20

const (
	tcpFrameLengthBytes = 4

	// DER/BER constructed APPLICATION identifier octets (X.690 §8.1.2: class 0x40 |
	// constructed 0x20 | tag < 31). Checking the outer tag byte before calling
	// gokrb5 Unmarshal avoids encoding/asn1 reflection and wrapper-error heap
	// allocations on non-matching messages (for example AS-REP/TGS-REP replies).
	asnAppConstructed = 0x60
	asnAppTagASReq    = asnAppConstructed | asnapptag.ASREQ
	asnAppTagTGSReq   = asnAppConstructed | asnapptag.TGSREQ
	asnAppTagKRBError = asnAppConstructed | asnapptag.KRBError

	reqTypeAS  = "AS-REQ"
	reqTypeTGS = "TGS-REQ"
)

var (
	errEmptyPayload     = errors.New("empty kerberos payload")
	errTCPFrameTooLarge = errors.New("kerberos tcp frame exceeds maximum length")
	errNoKDCResponse    = errors.New("no KDC response")
)

// ExtractRealm identifies an AS or TGS request and normalizes its realm.
func ExtractRealm(payload []byte) (string, string, error) {
	if len(payload) == 0 {
		return "", "", errEmptyPayload
	}
	switch payload[0] {
	case asnAppTagASReq:
		var asReq messages.ASReq
		if asReq.Unmarshal(payload) == nil {
			if realm := strings.ToUpper(strings.TrimSpace(asReq.ReqBody.Realm)); realm != "" {
				return realm, reqTypeAS, nil
			}
		}
	case asnAppTagTGSReq:
		var tgsReq messages.TGSReq
		if tgsReq.Unmarshal(payload) == nil {
			if realm := strings.ToUpper(strings.TrimSpace(tgsReq.ReqBody.Realm)); realm != "" {
				return realm, reqTypeTGS, nil
			}
		}
	}
	return "", "", errors.New("unsupported kerberos request type or missing realm")
}

// ReadFrame preserves short-read and EOF identity for the listener.
func ReadFrame(reader io.Reader) ([]byte, error) {
	if reader == nil {
		return nil, errors.New("kerberos frame reader is nil")
	}
	var header [tcpFrameLengthBytes]byte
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

// WriteFrame writes a bounded frame in one write. For *net.TCPConn it uses
// vectored I/O (net.Buffers) to avoid allocating and copying large frames.
func WriteFrame(writer io.Writer, payload []byte) error {
	if writer == nil {
		return errors.New("kerberos frame writer is nil")
	}
	size := len(payload)
	if size == 0 {
		return errEmptyPayload
	}
	if size > MaxFrame {
		return errTCPFrameTooLarge
	}
	if tcp, ok := writer.(*net.TCPConn); ok {
		if tcp == nil {
			return errors.New("kerberos frame writer is nil")
		}
		var header [tcpFrameLengthBytes]byte
		binary.BigEndian.PutUint32(header[:], uint32(size))
		bufs := net.Buffers{header[:], payload}
		total := int64(tcpFrameLengthBytes + size)
		written, err := bufs.WriteTo(tcp)
		if err == nil && written != total {
			return io.ErrShortWrite
		}
		return err //nolint:wrapcheck // Preserve the socket error for classification.
	}
	frame := make([]byte, tcpFrameLengthBytes+size)
	binary.BigEndian.PutUint32(frame[:tcpFrameLengthBytes], uint32(size))
	copy(frame[tcpFrameLengthBytes:], payload)
	n, err := writer.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err //nolint:wrapcheck // Preserve the socket error for classification.
}
