package kdc

import (
	"context"
	"net"
	"testing"

	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

func TestKRBErrorReasonMapping(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		code int32
		want string
	}{
		{errorcode.KDC_ERR_NONE, ""},
		{errorcode.KDC_ERR_PREAUTH_FAILED, "KDC_ERR_PREAUTH_FAILED"},
		{errorcode.KRB_AP_ERR_SKEW, "KRB_AP_ERR_SKEW"},
		{errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN, "KDC_ERR_S_PRINCIPAL_UNKNOWN"},
		{errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN, "KDC_ERR_C_PRINCIPAL_UNKNOWN"},
		{errorcode.KDC_ERR_SVC_UNAVAILABLE, "KDC_ERR_SVC_UNAVAILABLE"},
		{999, "KRB_ERR_999"},
	} {
		if got := ErrorReason(tc.code); got != tc.want {
			t.Errorf("ErrorReason(%d) = %q, want %q", tc.code, got, tc.want)
		}
		err := ObserveError(messages.KRBError{ErrorCode: tc.code, EText: "sensitive-user@example.test"})
		if got := observe.Reason(err); got != tc.want {
			t.Errorf("observe.Reason(ObserveError(%d)) = %q, want %q", tc.code, got, tc.want)
		}
		ptrErr := ObserveError(&messages.KRBError{ErrorCode: tc.code, EText: "sensitive-user@example.test"})
		if got := observe.Reason(ptrErr); got != tc.want {
			t.Errorf("observe.Reason(ObserveError(*%d)) = %q, want %q", tc.code, got, tc.want)
		}
	}
	if got := ReplyReason([]byte{asnAppTagASReq, 0x02, 0x05, 0x00}); got != "" {
		t.Errorf("ReplyReason(non-KRBError) = %q, want empty", got)
	}
}

func TestRaceExchangeEventSurfacesKRBErrorReason(t *testing.T) {
	t.Parallel()
	reply := protocolReply(t, errorcode.KDC_ERR_PREAUTH_FAILED)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		if _, readErr := ReadFrame(conn); readErr != nil {
			return
		}
		_ = WriteFrame(conn, reply)
	}()

	var events []observe.ExchangeEvent
	opts := Options{
		Hooks: observe.Hooks{
			Exchange: func(_ context.Context, event observe.ExchangeEvent) {
				events = append(events, event)
			},
		},
	}
	_, _, _, err = Race(t.Context(), []byte("req"), []string{listener.Addr().String()}, "EXAMPLE.TEST", "AS-REQ", "tcp", opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 exchange event, got %d", len(events))
	}
	if events[0].Outcome != observe.Success || events[0].Reason != "KDC_ERR_PREAUTH_FAILED" {
		t.Fatalf("unexpected KDC exchange event: %+v", events[0])
	}
}
