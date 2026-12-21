package sssdifp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/godbus/dbus/v5"
)

func networkCloseError(err error) error {
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (s *Service) closeWire() error {
	if s == nil || s.wire == nil {
		return nil
	}
	s.wireOnce.Do(func() { s.wireErr = networkCloseError(s.wire.Close()) })
	return s.wireErr
}

func (s *Service) writeReply(request *dbus.Message, body []any, failure *dbus.Error) error {
	if s == nil || request == nil {
		return errors.New("InfoPipe reply requires service and request")
	}
	sender, _ := request.Headers[dbus.FieldSender].Value().(string)
	if !strings.HasPrefix(sender, ":") {
		return errors.New("InfoPipe reply requires an authenticated destination")
	}
	reply := &dbus.Message{Type: dbus.TypeMethodReply, Headers: map[dbus.HeaderField]dbus.Variant{
		dbus.FieldDestination: dbus.MakeVariant(sender),
		dbus.FieldReplySerial: dbus.MakeVariant(request.Serial()),
	}, Body: body}
	if failure != nil {
		reply.Type = dbus.TypeError
		reply.Headers[dbus.FieldErrorName] = dbus.MakeVariant(failure.Name)
		reply.Body = failure.Body
	}
	reply.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(reply.Body...))
	ctx, cancel := context.WithTimeout(s.ctx, s.limits.IOTimeout)
	defer cancel()
	call := s.conn.SendWithContext(ctx, reply, nil)
	if call.Err != nil {
		return call.Err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("send InfoPipe reply canceled: %w", err)
	}
	return nil
}
