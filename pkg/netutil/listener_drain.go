package netutil

import (
	"errors"
	"net"
	"sync"
)

// ListenerDrain owns shutdown of UDP/TCP listeners sharing one Work budget.
// Its zero value is ready for use. All calls must use the same resources;
// unregister must be idempotent, as with RegisterLocalEndpoints.
type ListenerDrain struct {
	once     sync.Once
	closeErr error
}

// Close retains exclusions on any error. A timed-out worker drain can be
// rejoined, but a listener close failure remains visible on every call.
func (drain *ListenerDrain) Close(work *Work, serving *sync.WaitGroup, udp *net.UDPConn, tcp net.Listener, unregister func()) error {
	drain.once.Do(func() {
		work.Stop()
		if udp != nil {
			if err := udp.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				drain.closeErr = errors.Join(drain.closeErr, err)
			}
		}
		if tcp != nil {
			if err := tcp.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				drain.closeErr = errors.Join(drain.closeErr, err)
			}
		}
	})
	serving.Wait()
	err := errors.Join(drain.closeErr, work.Wait())
	if err == nil && unregister != nil {
		unregister()
	}
	return err
}
