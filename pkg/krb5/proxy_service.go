package krb5

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	kdc "github.com/otuschhoff/adbind/internal/kdcforward"
	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

const (
	defaultKRBProxyAddr = "127.0.0.1:88"
	kdcDialTimeout      = kdc.DialTimeout
	kdcRequestTimeout   = kdc.RequestTimeout
	maxKRBFrame         = kdc.MaxFrame
)

// ProxyService exposes a local Kerberos proxy that forwards KDC requests to
// KRB-enabled domain controllers for the request's target realm.
type ProxyService struct {
	logger *logging.Logger

	udpConn     *net.UDPConn
	tcpLn       net.Listener
	wg          sync.WaitGroup
	work        *netutil.Work
	closeOnce   sync.Once
	forward     func(context.Context, []byte, string) ([]byte, string, string, error)
	endpoint    *listeners.Endpoint
	failed      chan error
	drain       netutil.ListenerDrain
	unregister  func()
	legacyOwner *Owner
}

// StartProxyEndpoint owns one transport; legacy all-or-nothing callers are unchanged.
func StartProxyEndpoint(ctx context.Context, appLogger *logging.Logger, endpoint listeners.Endpoint, limits netutil.Limits, guard *netutil.LoopGuard, forward func(context.Context, []byte, string) ([]byte, string, string, error)) (*ProxyService, error) {
	if err := listeners.Validate([]listeners.Endpoint{endpoint}); err != nil {
		return nil, fmt.Errorf("validate Kerberos proxy endpoint: %w", err)
	}
	if !endpoint.Enabled || endpoint.Service != "kerberos" || forward == nil {
		return nil, errors.New("enabled Kerberos endpoint and forwarder are required")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start Kerberos proxy endpoint: %w", err)
	}
	endpoint.AllowedClients = slices.Clone(endpoint.AllowedClients)
	s := &ProxyService{logger: appLogger, forward: forward, endpoint: &endpoint, failed: make(chan error, 1), work: netutil.NewWork(limits)}
	s.unregister = guard.Register([]netip.AddrPort{endpoint.Address})
	fail := func(err error) (*ProxyService, error) {
		s.work.Stop()
		s.unregister()
		return nil, err
	}
	lc := net.ListenConfig{}
	switch endpoint.Transport {
	case "udp":
		packet, err := lc.ListenPacket(ctx, endpoint.Network(), endpoint.Address.String())
		if err != nil {
			return fail(fmt.Errorf("listen for Kerberos proxy datagrams: %w", err))
		}
		udp, ok := packet.(*net.UDPConn)
		if !ok {
			return fail(errors.Join(errors.New("kerberos endpoint requires a UDP socket"), packet.Close()))
		}
		s.udpConn = udp
		s.wg.Add(1)
		go s.serveUDP()
	default:
		tcp, err := lc.Listen(ctx, endpoint.Network(), endpoint.Address.String())
		if err != nil {
			return fail(fmt.Errorf("listen for Kerberos proxy streams: %w", err))
		}
		s.tcpLn = tcp
		s.wg.Add(1)
		go s.serveTCP()
	}
	return s, nil
}

// Done reports terminal listener failures from the proxy service.
func (s *ProxyService) Done() <-chan error { return s.failed }

func (s *ProxyService) terminal(err error) bool {
	if s.endpoint == nil {
		return false
	}
	select {
	case s.failed <- err:
	default:
	}
	return true
}

// StartProxyService starts UDP and TCP Kerberos proxy listeners on localhost:88.
// Both UDP and TCP listeners must bind successfully.
func StartProxyService(appLogger *logging.Logger) (*ProxyService, error) {
	return StartProxyServiceWithAddr(appLogger, defaultKRBProxyAddr)
}

// StartProxyServiceWithAddr starts UDP and TCP Kerberos proxy listeners at addr.
// Both UDP and TCP listeners must bind successfully.
func StartProxyServiceWithAddr(appLogger *logging.Logger, addr string) (*ProxyService, error) {
	return StartProxyServiceWithLimits(appLogger, addr, netutil.Limits{})
}

// StartProxyServiceWithLimits starts a proxy with explicit admission limits.
func StartProxyServiceWithLimits(appLogger *logging.Logger, addr string, limits netutil.Limits) (*ProxyService, error) {
	return (&Owner{logger: appLogger}).StartProxyServiceWithLimits(addr, limits)
}

// StartProxyServiceWithLimits starts a legacy proxy owned by o.
func (o *Owner) StartProxyServiceWithLimits(addr string, limits netutil.Limits) (*ProxyService, error) {
	return o.startProxyService(addr, limits, nil)
}

// StartProxyServiceWithForwarder starts a proxy using an explicit forwarding function.
func StartProxyServiceWithForwarder(appLogger *logging.Logger, addr string, limits netutil.Limits, forward func(context.Context, []byte, string) ([]byte, string, string, error)) (*ProxyService, error) {
	return (&Owner{logger: appLogger}).StartProxyServiceWithForwarder(addr, limits, forward)
}

// StartProxyServiceWithForwarder starts a legacy proxy owned by o with an explicit forwarder.
func (o *Owner) StartProxyServiceWithForwarder(addr string, limits netutil.Limits, forward func(context.Context, []byte, string) ([]byte, string, string, error)) (*ProxyService, error) {
	if forward == nil {
		return nil, errors.New("kerberos forwarder is required")
	}
	return o.startProxyService(addr, limits, forward)
}

// SnapshotForwarder validates and snapshots realm-to-KDC proxy routes.
func SnapshotForwarder(appLogger *logging.Logger, routes map[string][]string) (func(context.Context, []byte, string) ([]byte, string, string, error), error) {
	return (&Owner{logger: appLogger}).SnapshotForwarder(routes)
}

// SnapshotForwarder snapshots routes and uses this owner's routing health feedback.
func (o *Owner) SnapshotForwarder(routes map[string][]string) (func(context.Context, []byte, string) ([]byte, string, string, error), error) {
	snapshot, err := snapshotKDCRoutes(routes)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, payload []byte, transport string) ([]byte, string, string, error) {
		realm, kind, err := extractRealmFromKRBRequest(payload)
		if err != nil {
			return nil, "", "", err
		}
		candidates := snapshot[realm]
		if len(candidates) == 0 {
			return nil, realm, kind, errors.New("realm has no validated KDC route")
		}
		if transport != "tcp" && transport != "udp" {
			return nil, realm, kind, errors.New("invalid Kerberos transport")
		}
		return o.topology.raceForward(ctx, payload, candidates, realm, kind, transport)
	}, nil
}

func snapshotKDCRoutes(routes map[string][]string) (map[string][]string, error) {
	if len(routes) > 64 {
		return nil, errors.New("too many Kerberos realms")
	}
	snapshot := make(map[string][]string, len(routes))
	for realm, candidates := range routes {
		if realm == "" || len(realm) > 253 || len(candidates) > 64 {
			return nil, errors.New("invalid bounded Kerberos routing snapshot")
		}
		for _, candidate := range candidates {
			host, port, err := net.SplitHostPort(candidate)
			ip := net.ParseIP(host)
			if err != nil || ip == nil || ip.IsUnspecified() || (ip.IsLoopback() && port == strconv.Itoa(serviceport.Kerberos)) {
				return nil, errors.New("kerberos snapshot requires non-recursive explicit KDC endpoints")
			}
		}
		snapshot[strings.ToUpper(strings.TrimSpace(realm))] = append([]string(nil), candidates...)
	}
	return snapshot, nil
}

func (o *Owner) startProxyService(addr string, limits netutil.Limits, forward func(context.Context, []byte, string) ([]byte, string, string, error)) (*ProxyService, error) {
	service := &ProxyService{logger: o.logger, work: netutil.NewWork(limits), forward: forward, legacyOwner: o}
	if service.forward == nil {
		service.forward = o.topology.forwardRequest
	}

	var udpErr error
	if udpAddr, err := net.ResolveUDPAddr("udp", addr); err != nil {
		udpErr = err
	} else {
		service.udpConn, udpErr = net.ListenUDP("udp", udpAddr)
	}

	if service.udpConn == nil {
		service.work.Stop()
		return nil, fmt.Errorf("failed to bind KRB5 UDP on %s: %w", addr, udpErr)
	}
	var tcpErr error
	service.tcpLn, tcpErr = net.Listen("tcp", service.udpConn.LocalAddr().String())
	if tcpErr != nil {
		if err := service.udpConn.Close(); err != nil && !isClosedNetErr(err) {
			o.logger.Warnf("[KRB5-PROXY] UDP socket close failed: %v", err)
		}
		service.work.Stop()
		return nil, fmt.Errorf("failed to bind KRB5 TCP on %s: %w", addr, tcpErr)
	}

	o.proxies.Add(1)

	if service.udpConn != nil {
		service.wg.Add(1)
		go service.serveUDP()
		o.logger.Infof("[KRB5-PROXY] UDP service listening on %s", service.udpConn.LocalAddr().String())
	} else {
		o.logger.Warnf("[KRB5-PROXY] UDP service failed to bind %s", addr)
	}

	if service.tcpLn != nil {
		service.wg.Add(1)
		go service.serveTCP()
		o.logger.Infof("[KRB5-PROXY] TCP service listening on %s", service.tcpLn.Addr().String())
	} else {
		o.logger.Warnf("[KRB5-PROXY] TCP service failed to bind %s", addr)
	}

	return service, nil
}

// Close shuts down the proxy listeners.
func (s *ProxyService) Close() error {
	s.closeOnce.Do(func() {
		if s.legacyOwner != nil {
			s.legacyOwner.proxies.Add(-1)
		}
	})
	if err := s.drain.Close(s.work, &s.wg, s.udpConn, s.tcpLn, s.unregister); err != nil {
		return fmt.Errorf("drain Kerberos proxy listeners: %w", err)
	}
	return nil
}

func (s *ProxyService) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, 65535)

	for {
		n, remoteAddr, err := s.udpConn.ReadFromUDP(buf)
		if err != nil {
			if s.terminal(err) || isClosedNetErr(err) {
				return
			}
			s.logger.Warnf("[KRB5-PROXY] UDP read error: %v", err)
			continue
		}
		if s.endpoint != nil && !s.endpoint.Allows(remoteAddr) {
			continue
		}

		if !s.work.Acquire(udpRequestBytes) {
			continue
		}
		request := append([]byte(nil), buf[:n]...)
		go s.handleUDPRequest(request, remoteAddr)
	}
}

const udpRequestBytes = 12 * maxKRBFrame

func (s *ProxyService) handleUDPRequest(payload []byte, clientAddr *net.UDPAddr) {
	defer s.work.Release(udpRequestBytes)
	ctx, cancel := context.WithTimeout(s.work.Context, s.work.Limits.RequestTimeout)
	defer cancel()
	response, realm, reqType, fwdErr := s.forwardRequest(ctx, payload, "udp")
	if fwdErr != nil {
		s.logger.Debugf("[KRB5-PROXY] UDP forward failed realm=%s type=%s: %v", realm, reqType, fwdErr)
		return
	}
	if _, err := s.udpConn.WriteToUDP(response, clientAddr); err != nil && !isClosedNetErr(err) {
		s.logger.Warnf("[KRB5-PROXY] UDP write error: %v", err)
	}
}

func (s *ProxyService) serveTCP() {
	defer s.wg.Done()

	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			if s.terminal(err) || isClosedNetErr(err) {
				return
			}
			s.logger.Warnf("[KRB5-PROXY] TCP accept error: %v", err)
			continue
		}
		s.admitTCPConnection(conn)
	}
}

func (s *ProxyService) admitTCPConnection(conn net.Conn) {
	if s.endpoint != nil && !s.endpoint.Allows(conn.RemoteAddr()) {
		if err := conn.Close(); err != nil && !isClosedNetErr(err) {
			s.logger.Warnf("[KRB5-PROXY] denied TCP client close failed: %v", err)
		}
		return
	}
	if !s.work.Add(conn) {
		if err := conn.Close(); err != nil && !isClosedNetErr(err) {
			s.logger.Warnf("[KRB5-PROXY] rejected TCP client close failed: %v", err)
		}
		return
	}
	go func() {
		defer s.work.Remove(conn)
		s.handleTCPConnection(conn)
	}()
}

func (s *ProxyService) handleTCPConnection(conn net.Conn) {
	reader := bufio.NewReader(conn)
	for {
		if err := conn.SetReadDeadline(time.Now().Add(s.work.Limits.IOTimeout)); err != nil {
			return
		}
		if !s.work.Acquire(12 * maxKRBFrame) {
			return
		}
		if !s.handleTCPRequest(conn, reader) {
			s.work.Release(12 * maxKRBFrame)
			return
		}
		s.work.Release(12 * maxKRBFrame)
	}
}

func (s *ProxyService) handleTCPRequest(conn net.Conn, reader *bufio.Reader) bool {
	payload, err := readTCPFrame(reader)
	if err != nil {
		if !errors.Is(err, io.EOF) && !isClosedNetErr(err) {
			s.logger.Debugf("[KRB5-PROXY] TCP read error: %v", err)
		}
		return false
	}

	ctx, cancel := context.WithTimeout(s.work.Context, s.work.Limits.RequestTimeout)
	defer cancel()
	response, realm, reqType, fwdErr := s.forwardRequest(ctx, payload, "tcp")
	if fwdErr != nil {
		s.logger.Debugf("[KRB5-PROXY] TCP forward failed realm=%s type=%s: %v", realm, reqType, fwdErr)
		return false
	}
	if err := conn.SetWriteDeadline(time.Now().Add(s.work.Limits.IOTimeout)); err != nil {
		return false
	}
	if err := writeTCPFrame(conn, response); err != nil {
		if !isClosedNetErr(err) {
			s.logger.Debugf("[KRB5-PROXY] TCP write error: %v", err)
		}
		return false
	}
	return true
}

// A forwarder's success does not make an expired or retired request publishable.
func (s *ProxyService) forwardRequest(ctx context.Context, payload []byte, transport string) ([]byte, string, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", "", fmt.Errorf("before Kerberos forwarding: %w", err)
	}
	response, realm, kind, err := s.forward(ctx, payload, transport)
	if err != nil {
		return nil, realm, kind, err
	}
	if err := ctx.Err(); err != nil {
		return nil, realm, kind, fmt.Errorf("after Kerberos forwarding: %w", err)
	}
	return response, realm, kind, nil
}

func (t topology) forwardRequest(ctx context.Context, payload []byte, transport string) ([]byte, string, string, error) {
	realm, reqType, err := extractRealmFromKRBRequest(payload)
	if err != nil {
		return nil, "", "", err
	}

	candidates, err := t.kdcCandidates(ctx, realm, "")
	if err != nil {
		return nil, realm, reqType, err
	}
	if len(candidates) == 0 {
		return nil, realm, reqType, fmt.Errorf("no KRB-enabled DCs discovered for realm %s", realm)
	}

	if transport == "tcp" {
		return t.raceForward(ctx, payload, candidates, realm, reqType, "tcp")
	}
	return t.raceForward(ctx, payload, candidates, realm, reqType, "udp")
}

func extractRealmFromKRBRequest(payload []byte) (string, string, error) {
	realm, kind, err := kdc.ExtractRealm(payload)
	if err != nil {
		return realm, kind, fmt.Errorf("extract realm from Kerberos request: %w", err)
	}
	return realm, kind, nil
}

func readTCPFrame(reader *bufio.Reader) ([]byte, error) {
	payload, err := kdc.ReadFrame(reader)
	if err != nil {
		return payload, fmt.Errorf("read Kerberos TCP frame: %w", err)
	}
	return payload, nil
}

func writeTCPFrame(w io.Writer, payload []byte) error {
	if err := kdc.WriteFrame(w, payload); err != nil {
		return fmt.Errorf("write Kerberos TCP frame: %w", err)
	}
	return nil
}

func (t topology) raceForward(ctx context.Context, payload []byte, candidates []string, realm, reqType, transport string) ([]byte, string, string, error) {
	reply, err := kdc.Race(ctx, payload, candidates, realm, transport, t.transportOptions())
	if err != nil {
		return reply, realm, reqType, fmt.Errorf("forward Kerberos request to candidate KDCs: %w", err)
	}
	return reply, realm, reqType, nil
}

func (t topology) transportOptions() kdc.Options {
	dialer := net.Dialer{Timeout: kdcDialTimeout, Control: t.guard.Control}
	return kdc.Options{
		DialContext:  dialer.DialContext,
		BeginAttempt: t.beginKRBAttempt,
		Classify: func(err error) (error, bool) {
			feedback := err
			if dcrouter.ClassifyError(err) == dcrouter.FailureOther {
				feedback = nil
			}
			return feedback, dcrouter.Retryable(err)
		},
	}
}

func isClosedNetErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, net.ErrClosed) {
		return true
	}
	errText := strings.ToLower(err.Error())
	return strings.Contains(errText, "use of closed network connection")
}
