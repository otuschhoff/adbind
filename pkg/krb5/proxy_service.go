package krb5

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domain/discovery"
	"github.com/otuschhoff/adbind/pkg/logging"
)

const (
	defaultKRBProxyAddr = "127.0.0.1:88"
	kdcDialTimeout      = 2 * time.Second
	kdcRequestTimeout   = 5 * time.Second
)

// ProxyService exposes a local Kerberos proxy that forwards KDC requests to
// KRB-enabled domain controllers for the request's target realm.
type ProxyService struct {
	udpConn *net.UDPConn
	tcpLn   net.Listener
	wg      sync.WaitGroup
}

// StartProxyService starts UDP and TCP Kerberos proxy listeners on localhost:88.
// At least one listener must bind successfully.
func StartProxyService() (*ProxyService, error) {
	return StartProxyServiceWithAddr(defaultKRBProxyAddr)
}

// StartProxyServiceWithAddr starts UDP and TCP Kerberos proxy listeners at addr.
// At least one listener must bind successfully.
func StartProxyServiceWithAddr(addr string) (*ProxyService, error) {
	service := &ProxyService{}

	var udpErr error
	if udpAddr, err := net.ResolveUDPAddr("udp", addr); err != nil {
		udpErr = err
	} else {
		service.udpConn, udpErr = net.ListenUDP("udp", udpAddr)
	}

	service.tcpLn, _ = net.Listen("tcp", addr)

	if service.udpConn == nil && service.tcpLn == nil {
		if udpErr != nil {
			return nil, fmt.Errorf("failed to start KRB5 proxy service on %s (udp=%v, tcp=failed)", addr, udpErr)
		}
		return nil, fmt.Errorf("failed to start KRB5 proxy service on %s", addr)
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
	setProxyServiceRunning(false)

	var closeErr error
	if s.udpConn != nil {
		if err := s.udpConn.Close(); err != nil {
			closeErr = err
		}
	}
	if s.tcpLn != nil {
		if err := s.tcpLn.Close(); err != nil && closeErr == nil {
			closeErr = err
		}
	}
	s.wg.Wait()
	return closeErr
}

func (s *ProxyService) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, 65535)

	for {
		n, remoteAddr, err := s.udpConn.ReadFromUDP(buf)
		if err != nil {
			if isClosedNetErr(err) {
				return
			}
			logging.Warnf("[KRB5-PROXY] UDP read error: %v", err)
			continue
		}

		request := append([]byte(nil), buf[:n]...)
		go func(payload []byte, clientAddr *net.UDPAddr) {
			response, realm, reqType, fwdErr := s.forwardKerberosRequest(payload, "udp")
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
			if isClosedNetErr(err) {
				return
			}
			logging.Warnf("[KRB5-PROXY] TCP accept error: %v", err)
			continue
		}

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer c.Close()
			s.handleTCPConnection(c)
		}(conn)
	}
}

func (s *ProxyService) handleTCPConnection(conn net.Conn) {
	reader := bufio.NewReader(conn)
	for {
		payload, err := readTCPFrame(reader)
		if err != nil {
			if err != io.EOF && !isClosedNetErr(err) {
				logging.Debugf("[KRB5-PROXY] TCP read error: %v", err)
			}
			return
		}

		response, realm, reqType, fwdErr := s.forwardKerberosRequest(payload, "tcp")
		if fwdErr != nil {
			logging.Debugf("[KRB5-PROXY] TCP forward failed realm=%s type=%s: %v", realm, reqType, fwdErr)
			return
		}

		if err := writeTCPFrame(conn, response); err != nil {
			if !isClosedNetErr(err) {
				logging.Debugf("[KRB5-PROXY] TCP write error: %v", err)
			}
			return
		}
	}
}

func (s *ProxyService) forwardKerberosRequest(payload []byte, transport string) ([]byte, string, string, error) {
	realm, reqType, err := extractRealmFromKRBRequest(payload)
	if err != nil {
		return nil, "", "", err
	}

	candidates := kdcCandidatesForRealm(realm)
	if len(candidates) == 0 {
		return nil, realm, reqType, fmt.Errorf("no KRB-enabled DCs discovered for realm %s", realm)
	}

	if transport == "tcp" {
		return raceTCPForward(payload, candidates, realm, reqType)
	}
	return raceUDPForward(payload, candidates, realm, reqType)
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

func kdcCandidatesForRealm(realm string) []string {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(realm)), ".")
	if domain == "" {
		return nil
	}

	servers := dcrouter.GetKRBServersForDomain(domain)
	if len(servers) == 0 {
		_ = discovery.EnsureDomainDiscovered(domain)
		servers = dcrouter.GetKRBServersForDomain(domain)
	}

	if len(servers) == 0 {
		if primary := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(dns.GetPrimaryDNSDomain())), "."); primary != "" && primary != domain {
			_ = discovery.EnsureDomainDiscovered(primary)
		}
	}

	seen := make(map[string]struct{}, len(servers))
	result := make([]string, 0, len(servers))
	for _, server := range servers {
		endpoint := normalizeKDCAddress(server)
		if endpoint == "" {
			continue
		}
		if _, ok := seen[endpoint]; ok {
			continue
		}
		seen[endpoint] = struct{}{}
		result = append(result, endpoint)
	}
	return result
}

func raceUDPForward(payload []byte, candidates []string, realm, reqType string) ([]byte, string, string, error) {
	type result struct {
		response []byte
		err      error
		kdc      string
		dur      time.Duration
	}

	resultCh := make(chan result, len(candidates))
	start := time.Now()

	for _, candidate := range candidates {
		candidate := candidate
		go func() {
			attemptStart := time.Now()
			conn, err := net.DialTimeout("udp", candidate, kdcDialTimeout)
			if err != nil {
				resultCh <- result{err: err, kdc: candidate, dur: time.Since(attemptStart)}
				return
			}
			defer conn.Close()

			if err := conn.SetDeadline(time.Now().Add(kdcRequestTimeout)); err != nil {
				resultCh <- result{err: err, kdc: candidate, dur: time.Since(attemptStart)}
				return
			}

			if _, err := conn.Write(payload); err != nil {
				resultCh <- result{err: err, kdc: candidate, dur: time.Since(attemptStart)}
				return
			}

			buf := make([]byte, 65535)
			n, err := conn.Read(buf)
			if err != nil {
				resultCh <- result{err: err, kdc: candidate, dur: time.Since(attemptStart)}
				return
			}

			resultCh <- result{response: append([]byte(nil), buf[:n]...), kdc: candidate, dur: time.Since(attemptStart)}
		}()
	}

	var lastErr error
	for i := 0; i < len(candidates); i++ {
		res := <-resultCh
		if res.err == nil && len(res.response) > 0 {
			logging.Debugf("[KRB5-PROXY] %s realm=%s winner=%s winnerDuration=%s totalDuration=%s transport=udp candidates=%d", reqType, realm, res.kdc, res.dur, time.Since(start), len(candidates))
			return res.response, realm, reqType, nil
		}
		lastErr = res.err
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("all KDC UDP attempts failed")
	}
	return nil, realm, reqType, lastErr
}

func raceTCPForward(payload []byte, candidates []string, realm, reqType string) ([]byte, string, string, error) {
	type result struct {
		response []byte
		err      error
		kdc      string
		dur      time.Duration
	}

	resultCh := make(chan result, len(candidates))
	start := time.Now()

	for _, candidate := range candidates {
		candidate := candidate
		go func() {
			attemptStart := time.Now()
			conn, err := net.DialTimeout("tcp", candidate, kdcDialTimeout)
			if err != nil {
				resultCh <- result{err: err, kdc: candidate, dur: time.Since(attemptStart)}
				return
			}
			defer conn.Close()

			if err := conn.SetDeadline(time.Now().Add(kdcRequestTimeout)); err != nil {
				resultCh <- result{err: err, kdc: candidate, dur: time.Since(attemptStart)}
				return
			}

			if err := writeTCPFrame(conn, payload); err != nil {
				resultCh <- result{err: err, kdc: candidate, dur: time.Since(attemptStart)}
				return
			}

			response, err := readTCPFrame(bufio.NewReader(conn))
			if err != nil {
				resultCh <- result{err: err, kdc: candidate, dur: time.Since(attemptStart)}
				return
			}

			resultCh <- result{response: response, kdc: candidate, dur: time.Since(attemptStart)}
		}()
	}

	var lastErr error
	for i := 0; i < len(candidates); i++ {
		res := <-resultCh
		if res.err == nil && len(res.response) > 0 {
			logging.Debugf("[KRB5-PROXY] %s realm=%s winner=%s winnerDuration=%s totalDuration=%s transport=tcp candidates=%d", reqType, realm, res.kdc, res.dur, time.Since(start), len(candidates))
			return res.response, realm, reqType, nil
		}
		lastErr = res.err
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("all KDC TCP attempts failed")
	}
	return nil, realm, reqType, lastErr
}

func readTCPFrame(reader *bufio.Reader) ([]byte, error) {
	lengthBuf := make([]byte, 4)
	if _, err := io.ReadFull(reader, lengthBuf); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(lengthBuf)
	if length == 0 {
		return nil, fmt.Errorf("invalid kerberos tcp frame length")
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func writeTCPFrame(w io.Writer, payload []byte) error {
	if len(payload) == 0 {
		return fmt.Errorf("empty kerberos payload")
	}
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	_, err := w.Write(frame)
	return err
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
