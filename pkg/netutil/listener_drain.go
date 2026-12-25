package netutil

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

// ListenerDrain owns shutdown of UDP/TCP listeners sharing one Work budget.
// Its zero value is ready for use. All calls must use the same resources;
// unregister must be idempotent, as with LoopGuard.Register.
type ListenerDrain struct {
	once     sync.Once
	closeErr error
}

// Close retains exclusions on any error. A timed-out worker drain can be
// rejoined, but a listener close failure remains visible on every call.
func (drain *ListenerDrain) Close(work *Work, serving *sync.WaitGroup, udp *net.UDPConn, tcp net.Listener, unregister func()) error {
	if drain == nil {
		return errors.New("listener drain is nil")
	}
	drain.once.Do(func() {
		work.Stop()
		if udp != nil {
			drain.closeErr = errors.Join(drain.closeErr, closeEndpoint(udp))
		}
		if tcp != nil {
			drain.closeErr = errors.Join(drain.closeErr, closeEndpoint(tcp))
		}
	})
	if serving != nil {
		serving.Wait()
	}
	err := errors.Join(drain.closeErr, work.Wait())
	if err == nil && unregister != nil {
		unregister()
	}
	return err
}

func closeEndpoint(closer io.Closer) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("close listener panicked: %v", recovered)
		}
	}()
	if closeErr := closer.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
		return closeErr //nolint:wrapcheck // Preserve underlying listener close error.
	}
	return nil
}
