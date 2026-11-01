package nettest

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
)

func TestClientPolicyClosedErrors(t *testing.T) {
	for _, err := range []error{io.EOF, net.ErrClosed, connectionReset, connectionAborted} {
		if !clientPolicyClosed(&net.OpError{Op: "read", Err: &os.SyscallError{Syscall: "recv", Err: err}}) {
			t.Fatalf("wrapped native connection closure rejected: %v", err)
		}
	}
	for _, err := range []error{nil, io.ErrUnexpectedEOF, os.ErrDeadlineExceeded, errors.New("unrelated")} {
		if clientPolicyClosed(err) {
			t.Fatalf("non-closure error accepted: %v", err)
		}
	}
}
