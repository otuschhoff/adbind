//go:build !windows

package server

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

type socketConversationRecorder struct {
	file    *logging.PrivateRecord
	started time.Time
}

func newSocketConversationRecorder(dir string, conn net.Conn) (*socketConversationRecorder, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, nil
	}
	f, err := logging.NewPrivateRecord(dir, "conversation")
	if err != nil {
		return nil, err
	}
	rec := &socketConversationRecorder{file: f, started: time.Now().UTC()}
	if err := rec.writeHeader(conn); err != nil {
		_ = f.Close()
		return nil, err
	}
	return rec, nil
}

func sanitizeRecorderToken(value string) string {
	if value == "" {
		return "unknown"
	}
	var b strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	clean := strings.Trim(b.String(), "._-")
	if clean == "" {
		clean = "unknown"
	}
	if len(clean) > 64 {
		clean = clean[:64]
	}
	return clean
}

func (r *socketConversationRecorder) writeHeader(conn net.Conn) error {
	if r == nil || r.file == nil {
		return nil
	}
	local := ""
	remote := ""
	if conn != nil {
		if conn.LocalAddr() != nil {
			local = conn.LocalAddr().String()
		}
		if conn.RemoteAddr() != nil {
			remote = conn.RemoteAddr().String()
		}
	}
	_, err := fmt.Fprintf(r.file,
		"socket_conversation_start=%s\nlocal_addr=%q\nremote_addr=%q\n\n",
		r.started.Format(time.RFC3339Nano), local, remote)
	return err
}

func (r *socketConversationRecorder) RecordRequest(seq int, req *protocol.WinbinddRequest, raw []byte) error {
	if r == nil || r.file == nil {
		return nil
	}
	if _, err := fmt.Fprintf(r.file, "=== request #%d ts=%s ===\n", seq, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	if req != nil {
		if _, err := fmt.Fprintln(r.file, requestSummary(req)); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintln(r.file, "<nil request>"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(r.file, "raw_len=%d\npayload=omitted\n\n", len(raw)); err != nil {
		return err
	}
	return nil
}

func (r *socketConversationRecorder) RecordResponse(seq int, resp *protocol.WinbinddResponse, raw []byte) error {
	if r == nil || r.file == nil {
		return nil
	}
	if _, err := fmt.Fprintf(r.file, "=== response #%d ts=%s ===\n", seq, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	if resp != nil {
		if _, err := fmt.Fprintln(r.file, responseSummary(resp, raw)); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintln(r.file, "<nil response>"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(r.file, "raw_len=%d\npayload=omitted\n\n", len(raw)); err != nil {
		return err
	}
	return nil
}

func (r *socketConversationRecorder) Close() error {
	if r == nil || r.file == nil {
		return nil
	}
	_, _ = fmt.Fprintf(r.file, "socket_conversation_end=%s\n", time.Now().UTC().Format(time.RFC3339Nano))
	err := r.file.Close()
	r.file = nil
	return err
}
