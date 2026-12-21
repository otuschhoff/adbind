package windowsservice

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// MaxControlBytes bounds a single service control request or response frame.
const (
	MaxControlBytes          = 64 << 10
	controlSchemaVersion     = 1
	maxControlFields         = 32
	controlFrameHeaderBytes  = 4
	controlConnectionTimeout = 2 * time.Second
)

// Request is a versioned operation sent to the local service control endpoint.
type Request struct {
	SchemaVersion int    `json:"schema_version"`
	Operation     string `json:"operation"`
}

// Response is a versioned result returned by the local service control endpoint.
type Response struct {
	SchemaVersion int     `json:"schema_version"`
	OK            bool    `json:"ok"`
	ErrorCode     string  `json:"error_code,omitempty"`
	Status        *Status `json:"status,omitempty"`
}

type subject struct {
	reader bool
	admin  bool
}

func readFrame(reader io.Reader, target any) error {
	var prefix [controlFrameHeaderBytes]byte
	if _, err := io.ReadFull(reader, prefix[:]); err != nil {
		return fmt.Errorf("read control frame length: %w", err)
	}
	size := binary.BigEndian.Uint32(prefix[:])
	if size == 0 || size > MaxControlBytes {
		return errors.New("invalid control frame size")
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(reader, body); err != nil {
		return fmt.Errorf("read control frame body: %w", err)
	}
	keys := json.NewDecoder(bytes.NewReader(body))
	first, err := keys.Token()
	if err != nil || first != json.Delim('{') {
		return errors.New("control frame must contain an object")
	}
	seen := make(map[string]bool, 4)
	for keys.More() {
		token, err := keys.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] || len(seen) >= maxControlFields {
			return errors.New("invalid or duplicate control field")
		}
		seen[key] = true
		if err := keys.Decode(new(json.RawMessage)); err != nil {
			return fmt.Errorf("decode control field value: %w", err)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("decode control frame: %w", err)
	}

	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("trailing control data")
	}
	return nil
}

func validateResponse(request Request, response Response, name string, pid uint32) error {
	if response.SchemaVersion != controlSchemaVersion || response.OK && response.ErrorCode != "" ||
		!response.OK && (response.ErrorCode == "" || response.Status != nil) {
		return errors.New("invalid control response schema")
	}
	if response.OK && request.Operation == "status" {
		if response.Status == nil || response.Status.SchemaVersion != controlSchemaVersion || response.Status.Name != name ||
			int64(response.Status.ProcessID) != int64(pid) {
			return errors.New("invalid control status identity/schema")
		}
	} else if response.Status != nil {
		return errors.New("unexpected control status payload")
	}
	return nil
}

func writeFrame(writer io.Writer, value any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode control frame: %w", err)
	}
	size := len(body)
	if size == 0 || size > MaxControlBytes {
		return errors.New("control response exceeds bounded frame")
	}
	data := make([]byte, controlFrameHeaderBytes+size)
	binary.BigEndian.PutUint32(data[:controlFrameHeaderBytes], uint32(size))
	copy(data[controlFrameHeaderBytes:], body)
	n, err := writer.Write(data)
	if err != nil {
		return fmt.Errorf("write control frame: %w", err)
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func (r *runtimeOwner) handle(connection net.Conn, authenticate func(net.Conn) (subject, error)) error {
	if err := connection.SetDeadline(time.Now().Add(controlConnectionTimeout)); err != nil {
		return fmt.Errorf("set service control connection deadline: %w", err)
	}
	response := Response{SchemaVersion: controlSchemaVersion}
	var request Request
	if err := readFrame(connection, &request); err != nil {
		response.ErrorCode = "invalid_request"
		return errors.Join(err, writeFrame(connection, response))
	}
	peer, err := authenticate(connection)
	if err != nil {
		response.ErrorCode = "access_denied"
		return errors.Join(err, writeFrame(connection, response))
	}
	stop := false
	switch {
	case request.SchemaVersion != controlSchemaVersion:
		response.ErrorCode = "unsupported_schema"
	case !peer.reader && !peer.admin:
		response.ErrorCode = "access_denied"
	case request.Operation == "status":
		status := r.snapshot()
		response.OK, response.Status = true, &status
	case request.Operation == "stop" && !peer.admin:
		response.ErrorCode = "access_denied"
	case request.Operation == "stop":
		response.OK, stop = true, true
	default:
		response.ErrorCode = "unsupported_operation"
	}
	err = writeFrame(connection, response)
	if stop {
		r.cancel()
	}
	return err
}
