package krb5

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/gokrb5/v8/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v8/messages"
)

const (
	defaultKRBProxyAddr = "127.0.0.1:88"
	kdcDialTimeout      = 2 * time.Second
	kdcRequestTimeout   = 5 * time.Second
	maxKRBFrame         = 1 << 20
)

// ProxyService exposes a local Kerberos proxy that forwards KDC requests to
// KRB-enabled domain controllers for the request's target realm.
type ProxyService struct {
	udpConn    *net.UDPConn
	tcpLn      net.Listener
	wg         sync.WaitGroup
	work       *netutil.Work
	closeOnce  sync.Once
	forward    func(context.Context, []byte, string) ([]byte, string, string, error)
	endpoint   *listeners.Endpoint
	failed     chan error
	closeErr   error
	unregister func()
}

// StartProxyEndpoint owns one transport; legacy all-or-nothing callers are unchanged.
func StartProxyEndpoint(ctx context.Context, endpoint listeners.Endpoint, limits netutil.Limits, forward func(context.Context, []byte, string) ([]byte, string, string, error)) (*ProxyService, error) {
	if err := listeners.Validate([]listeners.Endpoint{endpoint}); err != nil {
		return nil, err
	}
	if !endpoint.Enabled || endpoint.Service != "kerberos" || forward == nil {
		return nil, errors.New("enabled Kerberos endpoint and forwarder are required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	endpoint.AllowedClients = slices.Clone(endpoint.AllowedClients)
	s := &ProxyService{forward: forward, endpoint: &endpoint, failed: make(chan error, 1), work: netutil.NewWork(limits)}
	s.unregister = netutil.RegisterLocalEndpoints([]netip.AddrPort{endpoint.Address})
	fail := func(err error) (*ProxyService, error) {
		s.work.Stop()
		s.unregister()
		return nil, err
	}
	lc := net.ListenConfig{}
	if endpoint.Transport == "udp" {
		packet, err := lc.ListenPacket(ctx, endpoint.Network(), endpoint.Address.String())
		if err != nil {
			return fail(err)
		}
		udp, ok := packet.(*net.UDPConn)
		if !ok {
			return fail(errors.Join(errors.New("Kerberos endpoint requires a UDP socket"), packet.Close()))
		}
		s.udpConn = udp
		s.wg.Add(1)
		go s.serveUDP()
	} else {
		tcp, err := lc.Listen(ctx, endpoint.Network(), endpoint.Address.String())
		if err != nil {
			return fail(err)
		}
		s.tcpLn = tcp
		s.wg.Add(1)
		go s.serveTCP()
	}
	return s, nil
}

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
func StartProxyService() (*ProxyService, error) {
	return StartProxyServiceWithAddr(defaultKRBProxyAddr)
}

// StartProxyServiceWithAddr starts UDP and TCP Kerberos proxy listeners at addr.
// Both UDP and TCP listeners must bind successfully.
func StartProxyServiceWithAddr(addr string) (*ProxyService, error) {
	return StartProxyServiceWithLimits(addr, netutil.Limits{})
}

func StartProxyServiceWithLimits(addr string, limits netutil.Limits) (*ProxyService, error) {
	return startProxyService(addr, limits, nil)
}

func StartProxyServiceWithForwarder(addr string, limits netutil.Limits, forward func(context.Context, []byte, string) ([]byte, string, string, error)) (*ProxyService, error) {
	if forward == nil {
		return nil, fmt.Errorf("Kerberos forwarder is required")
	}
	return startProxyService(addr, limits, forward)
}

func SnapshotForwarder(routes map[string][]string) (func(context.Context, []byte, string) ([]byte, string, string, error), error) {
	if len(routes) > 64 {
		return nil, fmt.Errorf("too many Kerberos realms")
	}
	snapshot := make(map[string][]string, len(routes))
	for realm, candidates := range routes {
		if realm == "" || len(realm) > 253 || len(candidates) > 64 {
			return nil, fmt.Errorf("invalid bounded Kerberos routing snapshot")
		}
		for _, candidate := range candidates {
			host, port, err := net.SplitHostPort(candidate)
			ip := net.ParseIP(host)
			if err != nil || ip == nil || ip.IsUnspecified() || (ip.IsLoopback() && port == "88") {
				return nil, fmt.Errorf("Kerberos snapshot requires non-recursive explicit KDC endpoints")
			}
		}
		snapshot[strings.ToUpper(strings.TrimSpace(realm))] = append([]string(nil), candidates...)
	}
	return func(ctx context.Context, payload []byte, transport string) ([]byte, string, string, error) {
		realm, kind, err := extractRealmFromKRBRequest(payload)
		if err != nil {
			return nil, "", "", err
		}
		candidates := snapshot[realm]
		if len(candidates) == 0 {
			return nil, realm, kind, fmt.Errorf("realm has no validated KDC route")
		}
		if transport != "tcp" && transport != "udp" {
			return nil, realm, kind, fmt.Errorf("invalid Kerberos transport")
		}
		return raceForwardContext(ctx, payload, candidates, realm, kind, transport)
	}, nil
}

func startProxyService(addr string, limits netutil.Limits, forward func(context.Context, []byte, string) ([]byte, string, string, error)) (*ProxyService, error) {
	service := &ProxyService{work: netutil.NewWork(limits), forward: forward}
	if service.forward == nil {
		service.forward = service.forwardKerberosRequestContext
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
		service.udpConn.Close()
		service.work.Stop()
		return nil, fmt.Errorf("failed to bind KRB5 TCP on %s: %w", addr, tcpErr)
	}

	setProxyServiceRunning(true)

	if service.udpConn != nil {
		service.wg.Add(1)
		go service.serveUDP()
		logging.Infof("[KRB5-PROXY] UDP service listening on %s", service.udpConn.LocalAddr().String())
	} else {
		logging.Warnf("[KRB5-PROXY] UDP service failed to bind %s", addr)
	}

	if service.tcpLn != nil {
		service.wg.Add(1)
		go service.serveTCP()
		logging.Infof("[KRB5-PROXY] TCP service listening on %s", service.tcpLn.Addr().String())
	} else {
		logging.Warnf("[KRB5-PROXY] TCP service failed to bind %s", addr)
	}

	return service, nil
}

// Close shuts down the proxy listeners.
func (s *ProxyService) Close() error {
	s.closeOnce.Do(func() {
		if s.endpoint == nil {
			setProxyServiceRunning(false)
		}
		s.work.Stop()
		if s.udpConn != nil {
			if err := s.udpConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				s.closeErr = errors.Join(s.closeErr, err)
			}
		}
		if s.tcpLn != nil {
			if err := s.tcpLn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				s.closeErr = errors.Join(s.closeErr, err)
			}
		}
	})
	s.wg.Wait()
	err := errors.Join(s.closeErr, s.work.Wait())
	if err == nil && s.unregister != nil {
		s.unregister()
	}
	return err
}

func (s *ProxyService) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, 65535)

	for {
		n, remoteAddr, err := s.udpConn.ReadFromUDP(buf)
		if err != nil {
			if s.terminal(err) {
				return
			}
			if isClosedNetErr(err) {
				return
			}
			if s.endpoint != nil && !s.endpoint.Allows(remoteAddr) {
				continue
			}
			logging.Warnf("[KRB5-PROXY] UDP read error: %v", err)
			continue
		}

		const requestBytes = 12 * maxKRBFrame
		if !s.work.Acquire(requestBytes) {
			continue
		}
		request := append([]byte(nil), buf[:n]...)
		go func(payload []byte, clientAddr *net.UDPAddr) {
			defer s.work.Release(requestBytes)
			ctx, cancel := context.WithTimeout(s.work.Context, s.work.Limits.RequestTimeout)
			defer cancel()
			response, realm, reqType, fwdErr := s.forward(ctx, payload, "udp")
			if fwdErr != nil {
				logging.Debugf("[KRB5-PROXY] UDP forward failed realm=%s type=%s: %v", realm, reqType, fwdErr)
				return
			}
			if _, err := s.udpConn.WriteToUDP(response, clientAddr); err != nil && !isClosedNetErr(err) {
				logging.Warnf("[KRB5-PROXY] UDP write error: %v", err)
			}
		}(request, remoteAddr)
	}
}

func (s *ProxyService) serveTCP() {
	defer s.wg.Done()

	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			if s.terminal(err) {
				return
			}
			if isClosedNetErr(err) {
				return
			}
			if s.endpoint != nil && !s.endpoint.Allows(conn.RemoteAddr()) {
				conn.Close()
				continue
			}
			logging.Warnf("[KRB5-PROXY] TCP accept error: %v", err)
			continue
		}

		if !s.work.Add(conn) {
			conn.Close()
			continue
		}
		go func(c net.Conn) {
			defer s.work.Remove(c)
			s.handleTCPConnection(c)
		}(conn)
	}
}

func (s *ProxyService) handleTCPConnection(conn net.Conn) {
	reader := bufio.NewReader(conn)
	for {
		conn.SetReadDeadline(time.Now().Add(s.work.Limits.IOTimeout))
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
		if err != io.EOF && !isClosedNetErr(err) {
			logging.Debugf("[KRB5-PROXY] TCP read error: %v", err)
		}
		return false
	}

	ctx, cancel := context.WithTimeout(s.work.Context, s.work.Limits.RequestTimeout)
	defer cancel()
	response, realm, reqType, fwdErr := s.forward(ctx, payload, "tcp")
	if fwdErr != nil {
		logging.Debugf("[KRB5-PROXY] TCP forward failed realm=%s type=%s: %v", realm, reqType, fwdErr)
		return false
	}
	conn.SetWriteDeadline(time.Now().Add(s.work.Limits.IOTimeout))
	if err := writeTCPFrame(conn, response); err != nil {
		if !isClosedNetErr(err) {
			logging.Debugf("[KRB5-PROXY] TCP write error: %v", err)
		}
		return false
	}
	return true
}

func (s *ProxyService) forwardKerberosRequest(payload []byte, transport string) ([]byte, string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), kdcRequestTimeout)
	defer cancel()
	return s.forwardKerberosRequestContext(ctx, payload, transport)
}

func (s *ProxyService) forwardKerberosRequestContext(ctx context.Context, payload []byte, transport string) ([]byte, string, string, error) {
	realm, reqType, err := extractRealmFromKRBRequest(payload)
	if err != nil {
		return nil, "", "", err
	}

	candidates, err := kdcCandidatesContext(ctx, realm, "")
	if err != nil {
		return nil, realm, reqType, err
	}
	if len(candidates) == 0 {
		return nil, realm, reqType, fmt.Errorf("no KRB-enabled DCs discovered for realm %s", realm)
	}

	if transport == "tcp" {
		return raceForwardContext(ctx, payload, candidates, realm, reqType, "tcp")
	}
	return raceForwardContext(ctx, payload, candidates, realm, reqType, "udp")
}

func extractRealmFromKRBRequest(payload []byte) (string, string, error) {
	if len(payload) == 0 {
		return "", "", fmt.Errorf("empty kerberos payload")
	}

	var asReq messages.ASReq
	if err := asReq.Unmarshal(payload); err == nil {
		realm := strings.ToUpper(strings.TrimSpace(asReq.ReqBody.Realm))
		if realm != "" {
			return realm, "AS-REQ", nil
		}
	}

	var tgsReq messages.TGSReq
	if err := tgsReq.Unmarshal(payload); err == nil {
		realm := strings.ToUpper(strings.TrimSpace(tgsReq.ReqBody.Realm))
		if realm != "" {
			return realm, "TGS-REQ", nil
		}
	}

	return "", "", fmt.Errorf("unsupported kerberos request type or missing realm")
}

func readTCPFrame(reader *bufio.Reader) ([]byte, error) {
	lengthBuf := make([]byte, 4)
	if _, err := io.ReadFull(reader, lengthBuf); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(lengthBuf)
	if length == 0 || length > maxKRBFrame {
		return nil, fmt.Errorf("invalid kerberos tcp frame length")
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func writeTCPFrame(w io.Writer, payload []byte) error {
	if len(payload) == 0 || len(payload) > maxKRBFrame {
		return fmt.Errorf("empty kerberos payload")
	}
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	_, err := io.Copy(w, bytes.NewReader(frame))
	return err
}

func raceForwardContext(ctx context.Context, payload []byte, candidates []string, realm, reqType, transport string) ([]byte, string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, kdcRequestTimeout)
	defer cancel()
	type result struct {
		data []byte
		err  error
	}
	results := make(chan result)
	jobs := make(chan string, len(candidates))
	for _, candidate := range candidates {
		jobs <- candidate
	}
	close(jobs)
	var workers sync.WaitGroup
	count := len(candidates)
	if count > 4 {
		count = 4
	}
	for index := 0; index < count; index++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for candidate := range jobs {
				if ctx.Err() != nil {
					return
				}
				complete, admitted := beginKRBAttempt(strings.ToLower(realm), candidate)
				var data []byte
				var err error
				if admitted {
					if transport == "auto" {
						data, err = forwardToKDC(ctx, payload, candidate, "udp")
						var reply messages.KRBError
						tooBig := err == nil && reply.Unmarshal(data) == nil && reply.ErrorCode == errorcode.KRB_ERR_RESPONSE_TOO_BIG
						if (err != nil || tooBig) && ctx.Err() == nil {
							data, err = forwardToKDC(ctx, payload, candidate, "tcp")
						}
					} else {
						data, err = forwardToKDC(ctx, payload, candidate, transport)
					}
					feedback := err
					var protocolError messages.KRBError
					if err == nil && protocolError.Unmarshal(data) == nil {
						feedback = protocolError
						if dcrouter.ClassifyError(protocolError) == dcrouter.FailureOther {
							feedback = nil
						}
						if dcrouter.Retryable(protocolError) {
							err = protocolError
						}
					}
					if ctx.Err() != nil {
						feedback = context.Canceled
					}
					complete(feedback)
				} else {
					err = fmt.Errorf("KDC %s in backoff: %w", candidate, &net.DNSError{Err: "unavailable", IsTemporary: true})
				}
				select {
				case results <- result{data, err}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	defer workers.Wait()
	defer cancel()
	var failures []error
	for range candidates {
		select {
		case <-ctx.Done():
			return nil, realm, reqType, ctx.Err()
		case result := <-results:
			if result.err == nil && len(result.data) > 0 {
				return result.data, realm, reqType, nil
			}
			if result.err != nil {
				failures = append(failures, result.err)
			}
		}
	}
	if len(failures) == 0 {
		failures = append(failures, fmt.Errorf("no KDC response"))
	}
	return nil, realm, reqType, errors.Join(failures...)
}

func forwardToKDC(ctx context.Context, payload []byte, candidate, transport string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, kdcDialTimeout)
	defer cancel()
	dialer := net.Dialer{Timeout: kdcDialTimeout, Control: netutil.GuardLocalProxyDial}
	conn, err := dialer.DialContext(ctx, transport, candidate)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := netutil.CloseOnCancel(ctx, conn)
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	if transport == "tcp" {
		if err := writeTCPFrame(conn, payload); err != nil {
			return nil, err
		}
		return readTCPFrame(bufio.NewReader(conn))
	}
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	buffer := make([]byte, 65535)
	count, err := conn.Read(buffer)
	return buffer[:count], err
}

func isClosedNetErr(err error) bool {
	if err == nil {
		return false
	}
	if err == net.ErrClosed {
		return true
	}
	errText := strings.ToLower(err.Error())
	return strings.Contains(errText, "use of closed network connection")
}
