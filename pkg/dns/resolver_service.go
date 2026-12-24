package dns

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

const (
	defaultResolverServiceAddr = "127.0.0.1:53"
	defaultAnswerTTL           = 30
	maxUDPPacketBytes          = 65535
	tcpFrameLengthBytes        = 2
	dnsHeaderQDCountOffset     = 4
	dnsHeaderQDCountEnd        = 6
)

//nolint:gochecknoglobals // Shared reader pool avoids per-connection bufio.Reader allocations.
var tcpReaderPool = sync.Pool{
	New: func() any { return bufio.NewReader(nil) },
}

// ResolverService exposes adbind's internal DNS resolver as a local UDP/TCP DNS service.
type ResolverService struct {
	logger *logging.Logger

	resolver   resolverLookups
	query      func(context.Context, []byte) ([]byte, error)
	udpConn    *net.UDPConn
	tcpLn      net.Listener
	wg         sync.WaitGroup
	work       *netutil.Work
	running    atomic.Bool // Legacy dual-transport service lifecycle.
	endpoint   *listeners.Endpoint
	failed     chan error
	drain      netutil.ListenerDrain
	unregister func()
}

type resolverLookups interface {
	LookupSRV(context.Context, string) (string, []*net.SRV, error)
	LookupHost(context.Context, string) ([]string, error)
	LookupAddr(context.Context, string) ([]string, error)
}

type wireQuestionResolver interface {
	ResolveDNS(context.Context, dnsmessage.Question) (*dnsmessage.Message, error)
}

// StartResolverEndpoint owns exactly one transport without changing legacy
// resolver/host integration state. Configuration is validated before binding.
func StartResolverEndpoint(ctx context.Context, appLogger *logging.Logger, endpoint listeners.Endpoint, limits netutil.Limits, guard *netutil.LoopGuard, query func(context.Context, []byte) ([]byte, error)) (*ResolverService, error) {
	if ctx == nil {
		return nil, errors.New("DNS endpoint requires context")
	}
	if err := listeners.Validate([]listeners.Endpoint{endpoint}); err != nil {
		return nil, fmt.Errorf("validate DNS endpoint: %w", err)
	}
	if !endpoint.Enabled || endpoint.Service != "dns" || query == nil {
		return nil, errors.New("enabled DNS endpoint and packet handler are required")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("before starting DNS endpoint: %w", err)
	}
	endpoint.AllowedClients = slices.Clone(endpoint.AllowedClients)
	s := &ResolverService{logger: appLogger, query: query, endpoint: &endpoint, failed: make(chan error, 1), work: netutil.NewWork(limits)}
	s.unregister = guard.Register([]netip.AddrPort{endpoint.Address})
	fail := func(err error) (*ResolverService, error) {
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
		if err := s.startUDPEndpoint(packet); err != nil {
			return fail(err)
		}
		return s, nil
	}
	tcp, err := lc.Listen(ctx, endpoint.Network(), endpoint.Address.String())
	if err != nil {
		return fail(err)
	}
	s.tcpLn = tcp
	s.wg.Add(1)
	go s.serveTCP()
	return s, nil
}

func (s *ResolverService) startUDPEndpoint(packet net.PacketConn) error {
	udp, ok := packet.(*net.UDPConn)
	if !ok {
		return errors.Join(errors.New("DNS endpoint requires a UDP socket"), packet.Close())
	}
	s.udpConn = udp
	s.wg.Add(1)
	go s.serveUDP()
	return nil
}

// Done returns the endpoint failure channel, or nil for a legacy dual-listener service.
func (s *ResolverService) Done() <-chan error {
	if s == nil {
		return nil
	}
	return s.failed
}

func (s *ResolverService) terminal(err error) bool {
	if s.endpoint == nil {
		return false
	}
	select {
	case s.failed <- err:
	default:
	}
	return true
}

// StartLocalResolverService starts UDP and TCP DNS listeners on localhost:53.
// It returns a service only when both listeners start successfully.
func StartLocalResolverService(appLogger *logging.Logger, resolver *CachingResolver) (*ResolverService, error) {
	return StartLocalResolverServiceWithAddr(appLogger, defaultResolverServiceAddr, resolver)
}

// StartLocalResolverServiceWithAddr starts UDP and TCP DNS listeners at the provided address.
// It returns a service only when both listeners start successfully.
func StartLocalResolverServiceWithAddr(appLogger *logging.Logger, addr string, resolver *CachingResolver) (*ResolverService, error) {
	return StartLocalResolverServiceWithLimits(appLogger, addr, netutil.Limits{}, resolver)
}

// StartLocalResolverServiceWithLimits starts the legacy UDP/TCP resolver with the supplied admission limits.
func StartLocalResolverServiceWithLimits(appLogger *logging.Logger, addr string, limits netutil.Limits, resolver *CachingResolver) (*ResolverService, error) {
	if resolver == nil {
		resolver = osResolver(appLogger)
	}
	return startResolverService(appLogger, addr, limits, resolver)
}

func startResolverService(appLogger *logging.Logger, addr string, limits netutil.Limits, resolver resolverLookups) (*ResolverService, error) {
	return startResolverServiceWithHandler(appLogger, addr, limits, resolver, nil)
}

// StartResolverServiceWithHandler starts UDP and TCP listeners backed by query.
func StartResolverServiceWithHandler(appLogger *logging.Logger, addr string, limits netutil.Limits, query func(context.Context, []byte) ([]byte, error)) (*ResolverService, error) {
	if query == nil {
		return nil, errors.New("DNS packet handler is required")
	}
	return startResolverServiceWithHandler(appLogger, addr, limits, nil, query)
}

func startResolverServiceWithHandler(appLogger *logging.Logger, addr string, limits netutil.Limits, resolver resolverLookups, query func(context.Context, []byte) ([]byte, error)) (*ResolverService, error) {
	service := &ResolverService{logger: appLogger, resolver: resolver, query: query, work: netutil.NewWork(limits)}
	if service.query == nil {
		service.query = service.handleDNSQueryContext
	}

	tcpLn, udpConn, bindErr := bindResolverListeners(addr)
	if bindErr != nil {
		service.work.Stop()
		return nil, bindErr
	}
	service.tcpLn, service.udpConn = tcpLn, udpConn

	service.running.Store(true)

	if service.udpConn != nil {
		service.wg.Add(1)
		go service.serveUDP()
		if appLogger != nil {
			appLogger.Infof("[DNS-SVC] UDP resolver service listening on %s", service.udpConn.LocalAddr().String())
		}
	} else if appLogger != nil {
		appLogger.Warnf("[DNS-SVC] UDP resolver service failed to bind %s", addr)
	}

	if service.tcpLn != nil {
		service.wg.Add(1)
		go service.serveTCP()
		if appLogger != nil {
			appLogger.Infof("[DNS-SVC] TCP resolver service listening on %s", service.tcpLn.Addr().String())
		}
	} else if appLogger != nil {
		appLogger.Warnf("[DNS-SVC] TCP resolver service failed to bind %s", addr)
	}

	return service, nil
}

func bindResolverListeners(addr string) (net.Listener, *net.UDPConn, error) {
	_, port, splitErr := net.SplitHostPort(addr)
	if splitErr != nil || port != "0" {
		return bindResolverTCPFirst(addr)
	}
	// On Windows, WinNAT/Hyper-V can reserve contiguous 100-port UDP exclusion
	// blocks while TCP allocates sequentially inside them. Try TCP-first once,
	// then fall back to UDP-first ephemeral allocation so the OS UDP allocator
	// skips UDP-excluded ranges.
	if tcpLn, udpConn, err := bindResolverTCPFirst(addr); err == nil {
		return tcpLn, udpConn, nil
	}
	const maxUDPFirstAttempts = 8
	var lastErr error
	for range maxUDPFirstAttempts {
		tcpLn, udpConn, err := bindResolverUDPFirst(addr)
		if err == nil {
			return tcpLn, udpConn, nil
		}
		lastErr = err
	}
	return nil, nil, lastErr
}

func bindResolverTCPFirst(addr string) (net.Listener, *net.UDPConn, error) {
	tcpLn, tcpErr := net.Listen("tcp", addr)
	if tcpErr != nil {
		return nil, nil, fmt.Errorf("failed to bind DNS TCP on %s: %w", addr, tcpErr)
	}
	udpAddr, udpErr := net.ResolveUDPAddr("udp", tcpLn.Addr().String())
	var udpConn *net.UDPConn
	if udpErr == nil {
		udpConn, udpErr = net.ListenUDP("udp", udpAddr)
	}
	if udpErr != nil {
		return nil, nil, fmt.Errorf("failed to bind DNS UDP on %s: %w", addr, errors.Join(udpErr, tcpLn.Close()))
	}
	return tcpLn, udpConn, nil
}

func bindResolverUDPFirst(addr string) (net.Listener, *net.UDPConn, error) {
	udpAddr, udpErr := net.ResolveUDPAddr("udp", addr)
	if udpErr != nil {
		return nil, nil, fmt.Errorf("failed to resolve DNS UDP on %s: %w", addr, udpErr)
	}
	udpConn, udpErr := net.ListenUDP("udp", udpAddr)
	if udpErr != nil {
		return nil, nil, fmt.Errorf("failed to bind DNS UDP on %s: %w", addr, udpErr)
	}
	tcpLn, tcpErr := net.Listen("tcp", udpConn.LocalAddr().String())
	if tcpErr != nil {
		return nil, nil, fmt.Errorf("failed to bind DNS TCP on %s: %w", addr, errors.Join(tcpErr, udpConn.Close()))
	}
	return tcpLn, udpConn, nil
}

// Close stops all resolver service listeners.
func (s *ResolverService) Close() error {
	if s == nil {
		return nil
	}
	s.running.Store(false)
	if err := s.drain.Close(s.work, &s.wg, s.udpConn, s.tcpLn, s.unregister); err != nil {
		return fmt.Errorf("drain DNS listeners: %w", err)
	}
	return nil
}

func (s *ResolverService) warnf(format string, args ...any) {
	if s != nil && s.logger != nil {
		s.logger.Warnf(format, args...)
	}
}

func (s *ResolverService) debugf(format string, args ...any) {
	if s != nil && s.logger != nil {
		s.logger.Debugf(format, args...)
	}
}

func (s *ResolverService) errorf(format string, args ...any) {
	if s != nil && s.logger != nil {
		s.logger.Errorf(format, args...)
	}
}

const requestBytes = 4*maxUDPPacketBytes + 4096

func (s *ResolverService) serveUDP() {
	defer s.wg.Done()
	defer func() {
		if recovered := recover(); recovered != nil {
			err := fmt.Errorf("DNS UDP server panicked: %v", recovered)
			s.errorf("[DNS-SVC] %v", err)
			s.terminal(err)
		}
	}()
	buf := make([]byte, maxUDPPacketBytes)

	for {
		n, remoteAddr, err := s.udpConn.ReadFromUDP(buf)
		if err != nil {
			if s.terminal(err) || isClosedNetErr(err) {
				return
			}
			s.warnf("[DNS-SVC] UDP read error: %v", err)
			continue
		}
		if n == 0 || (s.endpoint != nil && !s.endpoint.Allows(remoteAddr)) {
			continue
		}

		if !s.work.Acquire(requestBytes) {
			continue
		}
		query := bytes.Clone(buf[:n])
		go s.handleUDPPacket(query, remoteAddr)
	}
}

func (s *ResolverService) handleUDPPacket(data []byte, addr *net.UDPAddr) {
	defer s.work.Release(requestBytes)
	defer func() {
		if recovered := recover(); recovered != nil {
			s.errorf("[DNS-SVC] recovered panic in UDP packet handler: %v", recovered)
		}
	}()
	response, err := s.queryPacket(data)
	if err != nil {
		s.debugf("[DNS-SVC] UDP query handling failed: %v", err)
		return
	}
	if _, err := s.udpConn.WriteToUDP(response, addr); err != nil && !isClosedNetErr(err) {
		s.warnf("[DNS-SVC] UDP write error: %v", err)
	}
}

func (s *ResolverService) serveTCP() {
	defer s.wg.Done()
	defer func() {
		if recovered := recover(); recovered != nil {
			err := fmt.Errorf("DNS TCP server panicked: %v", recovered)
			s.errorf("[DNS-SVC] %v", err)
			s.terminal(err)
		}
	}()

	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			if s.terminal(err) || isClosedNetErr(err) {
				return
			}
			s.warnf("[DNS-SVC] TCP accept error: %v", err)
			continue
		}
		if s.endpoint != nil && !s.endpoint.Allows(conn.RemoteAddr()) {
			closeUnadmittedTCPClient(s.logger, conn, "denied")
			continue
		}

		if !s.work.Add(conn) {
			closeUnadmittedTCPClient(s.logger, conn, "rejected")
			continue
		}
		go func(c net.Conn) {
			defer s.work.Remove(c)
			s.handleTCPConnection(c)
		}(conn)
	}
}

func closeUnadmittedTCPClient(appLogger *logging.Logger, conn net.Conn, disposition string) {
	if err := conn.Close(); err != nil && !isClosedNetErr(err) && appLogger != nil {
		appLogger.Warnf("[DNS-SVC] %s TCP client close failed: %v", disposition, err)
	}
}

func (s *ResolverService) handleTCPConnection(conn net.Conn) {
	if !s.work.Acquire(requestBytes) {
		return
	}
	defer s.work.Release(requestBytes)
	defer func() {
		if recovered := recover(); recovered != nil {
			s.errorf("[DNS-SVC] recovered panic in TCP connection handler: %v", recovered)
		}
	}()
	reader, ok := tcpReaderPool.Get().(*bufio.Reader)
	if !ok || reader == nil {
		reader = bufio.NewReader(conn)
	} else {
		reader.Reset(conn)
	}
	defer func() {
		reader.Reset(nil)
		tcpReaderPool.Put(reader)
	}()
	for {
		msg := s.readTCPQuery(conn, reader)
		if msg == nil {
			return
		}

		response, err := s.queryPacket(msg)
		if err != nil {
			s.debugf("[DNS-SVC] TCP query handling failed: %v", err)
			continue
		}

		if !s.writeTCPResponse(conn, response) {
			return
		}
	}
}

func (s *ResolverService) readTCPQuery(conn net.Conn, reader *bufio.Reader) []byte {
	if err := conn.SetReadDeadline(time.Now().Add(s.work.Limits.IOTimeout)); err != nil {
		if !isClosedNetErr(err) {
			s.debugf("[DNS-SVC] TCP read deadline setup failed: %v", err)
		}
		return nil
	}
	var lengthBuf [tcpFrameLengthBytes]byte
	if _, err := io.ReadFull(reader, lengthBuf[:]); err != nil {
		if err != io.EOF && !isClosedNetErr(err) {
			s.debugf("[DNS-SVC] TCP length read error: %v", err)
		}
		return nil
	}
	msgLen := int(binary.BigEndian.Uint16(lengthBuf[:]))
	if msgLen == 0 {
		return nil
	}
	msg := make([]byte, msgLen)
	if _, err := io.ReadFull(reader, msg); err != nil {
		s.debugf("[DNS-SVC] TCP payload read error: %v", err)
		return nil
	}
	return msg
}

func (s *ResolverService) writeTCPResponse(conn net.Conn, response []byte) bool {
	responseLen := len(response)
	if responseLen > math.MaxUint16 {
		return false
	}
	if err := conn.SetWriteDeadline(time.Now().Add(s.work.Limits.IOTimeout)); err != nil {
		if !isClosedNetErr(err) {
			s.debugf("[DNS-SVC] TCP write deadline setup failed: %v", err)
		}
		return false
	}
	err := writeFramedTCPResponse(conn, response)
	if err != nil {
		if !isClosedNetErr(err) {
			s.debugf("[DNS-SVC] TCP write error: %v", err)
		}
		return false
	}
	return true
}

func writeFramedTCPResponse(conn net.Conn, response []byte) error {
	responseLen := len(response)
	if tcp, ok := conn.(*net.TCPConn); ok {
		var header [tcpFrameLengthBytes]byte
		binary.BigEndian.PutUint16(header[:], uint16(responseLen)) //nolint:gosec // Caller bounds responseLen <= math.MaxUint16.
		bufs := net.Buffers{header[:], response}
		written, err := bufs.WriteTo(tcp)
		if err != nil {
			return fmt.Errorf("write TCP DNS response: %w", err)
		}
		if written != int64(len(header)+responseLen) {
			return io.ErrShortWrite
		}
		return nil
	}
	out := make([]byte, tcpFrameLengthBytes+responseLen)
	binary.BigEndian.PutUint16(out[:tcpFrameLengthBytes], uint16(responseLen)) //nolint:gosec // Caller bounds responseLen <= math.MaxUint16.
	copy(out[tcpFrameLengthBytes:], response)
	written, err := conn.Write(out)
	if err != nil {
		return fmt.Errorf("write TCP DNS response: %w", err)
	}
	if written != len(out) {
		return io.ErrShortWrite
	}
	return nil
}

func (s *ResolverService) queryPacket(packet []byte) ([]byte, error) {
	parent := s.work.Context
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, s.work.Limits.RequestTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("before DNS query handling: %w", err)
	}
	query := s.query
	if query == nil {
		query = s.handleDNSQueryContext
	}
	response, err := query(ctx, packet)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("after DNS query handling: %w", err)
	}
	return response, nil
}

func (s *ResolverService) handleDNSQuery(query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
	defer cancel()
	return s.handleDNSQueryContext(ctx, query)
}

// QueryWithResolver decodes a DNS wire request and answers it with resolver.
func QueryWithResolver(ctx context.Context, appLogger *logging.Logger, resolver Resolver, query []byte) ([]byte, error) {
	if ctx == nil {
		return nil, errors.New("DNS query requires context")
	}
	if resolver == nil {
		return nil, errors.New("validated DNS resolver is required")
	}
	return (&ResolverService{logger: appLogger, resolver: resolver}).handleDNSQueryContext(ctx, query)
}

func (s *ResolverService) handleDNSQueryContext(ctx context.Context, query []byte) ([]byte, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil, fmt.Errorf("parse DNS query header: %w", err)
	}
	if len(query) < dnsHeaderQDCountEnd || binary.BigEndian.Uint16(query[dnsHeaderQDCountOffset:dnsHeaderQDCountEnd]) != 1 {
		header.Response = true
		header.RCode = dnsmessage.RCodeFormatError
		packet, packErr := (&dnsmessage.Message{Header: header}).Pack()
		if packErr != nil {
			return nil, fmt.Errorf("pack DNS format error reply: %w", packErr)
		}
		return packet, nil
	}

	questions := make([]dnsmessage.Question, 0, 1)
	for {
		q, qErr := parser.Question()
		if errors.Is(qErr, dnsmessage.ErrSectionDone) {
			break
		}
		if qErr != nil {
			return nil, fmt.Errorf("parse DNS question: %w", qErr)
		}
		questions = append(questions, q)
	}

	if wire, ok := s.resolver.(wireQuestionResolver); ok && len(questions) == 1 {
		return s.resolveWireQuestion(ctx, wire, header, questions)
	}

	return s.buildCompatibilityReply(ctx, header, questions)
}

func (s *ResolverService) resolveWireQuestion(ctx context.Context, wire wireQuestionResolver, header dnsmessage.Header, questions []dnsmessage.Question) ([]byte, error) {
	question := questions[0]
	qualified, nameErr := dnsmessage.NewName(ensureTrailingDot(s.qualifyQueryName(question.Name.String())))
	if nameErr != nil {
		return nil, fmt.Errorf("qualify DNS question name: %w", nameErr)
	}
	question.Name = qualified
	message, resolveErr := wire.ResolveDNS(ctx, question)
	if resolveErr != nil || message == nil {
		message = &dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeServerFailure}}
	}
	message.ID = header.ID
	message.Response = true
	message.RecursionDesired = header.RecursionDesired
	message.Questions = questions
	packet, packErr := message.Pack()
	if packErr != nil {
		return nil, fmt.Errorf("pack resolved DNS reply: %w", packErr)
	}
	return packet, nil
}

func (s *ResolverService) buildCompatibilityReply(ctx context.Context, header dnsmessage.Header, questions []dnsmessage.Question) ([]byte, error) {
	responseHeader := dnsmessage.Header{
		ID:                 header.ID,
		Response:           true,
		RecursionAvailable: true,
		RecursionDesired:   header.RecursionDesired,
		OpCode:             header.OpCode,
	}

	builder := dnsmessage.NewBuilder(nil, responseHeader)
	builder.EnableCompression()
	if startQuestionsErr := builder.StartQuestions(); startQuestionsErr != nil {
		return nil, fmt.Errorf("start DNS reply questions: %w", startQuestionsErr)
	}
	for i := range questions {
		if questionErr := builder.Question(questions[i]); questionErr != nil {
			return nil, fmt.Errorf("append DNS reply question: %w", questionErr)
		}
	}
	if startAnswersErr := builder.StartAnswers(); startAnswersErr != nil {
		return nil, fmt.Errorf("start DNS reply answers: %w", startAnswersErr)
	}

	rcode := dnsmessage.RCodeSuccess
	for i := range questions {
		_, rErr := s.answerQuestionContext(ctx, &builder, questions[i])
		if rErr != nil {
			var dnsErr *net.DNSError
			if errors.As(rErr, &dnsErr) && dnsErr.IsNotFound {
				rcode = dnsmessage.RCodeNameError
				continue
			}
			rcode = dnsmessage.RCodeServerFailure
		}
	}

	finalMsg, err := builder.Finish()
	if err != nil {
		return nil, fmt.Errorf("finish DNS reply: %w", err)
	}

	if rcode == dnsmessage.RCodeSuccess {
		return finalMsg, nil
	}

	responseHeader.RCode = rcode
	return buildEmptyErrorReply(responseHeader, questions)
}

func buildEmptyErrorReply(responseHeader dnsmessage.Header, questions []dnsmessage.Question) ([]byte, error) {
	reBuilder := dnsmessage.NewBuilder(nil, responseHeader)
	reBuilder.EnableCompression()
	if err := reBuilder.StartQuestions(); err != nil {
		return nil, fmt.Errorf("start DNS error reply questions: %w", err)
	}
	for i := range questions {
		if err := reBuilder.Question(questions[i]); err != nil {
			return nil, fmt.Errorf("append DNS error reply question: %w", err)
		}
	}
	if err := reBuilder.StartAnswers(); err != nil {
		return nil, fmt.Errorf("start empty DNS error reply answers: %w", err)
	}
	packet, finishErr := reBuilder.Finish()
	if finishErr != nil {
		return nil, fmt.Errorf("finish DNS error reply: %w", finishErr)
	}
	return packet, nil
}

func (s *ResolverService) answerQuestionContext(ctx context.Context, builder *dnsmessage.Builder, question dnsmessage.Question) (int, error) {
	if question.Class != dnsmessage.ClassINET {
		return 0, nil
	}

	name := s.qualifyQueryName(question.Name.String())

	switch question.Type {
	case dnsmessage.TypeA:
		return s.answerIPv4(ctx, builder, question, name)
	case dnsmessage.TypeAAAA:
		return s.answerIPv6(ctx, builder, question, name)
	case dnsmessage.TypePTR:
		return s.answerPTR(ctx, builder, question, name)
	case dnsmessage.TypeSRV:
		return s.answerSRV(ctx, builder, question, name)
	case dnsmessage.TypeNS, dnsmessage.TypeCNAME, dnsmessage.TypeSOA, dnsmessage.TypeMX, dnsmessage.TypeTXT,
		dnsmessage.TypeOPT, dnsmessage.TypeSVCB, dnsmessage.TypeHTTPS, dnsmessage.TypeWKS, dnsmessage.TypeHINFO,
		dnsmessage.TypeMINFO, dnsmessage.TypeAXFR, dnsmessage.TypeALL:
		// These types are handled only by the wire resolver.
		return 0, nil
	default:
		// Unknown types also get an empty compatibility reply.
		return 0, nil
	}
}

func (s *ResolverService) answerIPv4(ctx context.Context, builder *dnsmessage.Builder, question dnsmessage.Question, name string) (int, error) {
	addrs, err := s.resolver.LookupHost(ctx, name)
	if err != nil {
		return 0, fmt.Errorf("look up IPv4 DNS answers: %w", err)
	}
	written := 0
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip == nil || ip.To4() == nil {
			continue
		}
		var body dnsmessage.AResource
		copy(body.A[:], ip.To4())
		err = builder.AResource(dnsmessage.ResourceHeader{
			Name:  question.Name,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
			TTL:   defaultAnswerTTL,
		}, body)
		if err != nil {
			return written, fmt.Errorf("append IPv4 DNS answer: %w", err)
		}
		written++
	}
	return written, nil
}

func (s *ResolverService) answerIPv6(ctx context.Context, builder *dnsmessage.Builder, question dnsmessage.Question, name string) (int, error) {
	addrs, err := s.resolver.LookupHost(ctx, name)
	if err != nil {
		return 0, fmt.Errorf("look up IPv6 DNS answers: %w", err)
	}
	written := 0
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip == nil || ip.To4() != nil {
			continue
		}
		ip16 := ip.To16()
		if ip16 == nil {
			continue
		}
		var body dnsmessage.AAAAResource
		copy(body.AAAA[:], ip16)
		err = builder.AAAAResource(dnsmessage.ResourceHeader{
			Name:  question.Name,
			Type:  dnsmessage.TypeAAAA,
			Class: dnsmessage.ClassINET,
			TTL:   defaultAnswerTTL,
		}, body)
		if err != nil {
			return written, fmt.Errorf("append IPv6 DNS answer: %w", err)
		}
		written++
	}
	return written, nil
}

func (s *ResolverService) answerPTR(ctx context.Context, builder *dnsmessage.Builder, question dnsmessage.Question, name string) (int, error) {
	ipAddr, err := reverseLookupNameToIP(name)
	if err != nil {
		return 0, err
	}
	names, err := s.resolver.LookupAddr(ctx, ipAddr)
	if err != nil {
		return 0, fmt.Errorf("look up DNS pointer answers: %w", err)
	}
	written := 0
	for _, resolvedName := range names {
		ptrName, nErr := dnsmessage.NewName(ensureTrailingDot(resolvedName))
		if nErr != nil {
			continue
		}
		err = builder.PTRResource(dnsmessage.ResourceHeader{
			Name:  question.Name,
			Type:  dnsmessage.TypePTR,
			Class: dnsmessage.ClassINET,
			TTL:   defaultAnswerTTL,
		}, dnsmessage.PTRResource{PTR: ptrName})
		if err != nil {
			return written, fmt.Errorf("append DNS pointer answer: %w", err)
		}
		written++
	}
	return written, nil
}

func (s *ResolverService) answerSRV(ctx context.Context, builder *dnsmessage.Builder, question dnsmessage.Question, name string) (int, error) {
	_, records, err := s.resolver.LookupSRV(ctx, name)
	if err != nil {
		return 0, fmt.Errorf("look up DNS service answers: %w", err)
	}
	written := 0
	for _, record := range records {
		targetName, nErr := dnsmessage.NewName(ensureTrailingDot(record.Target))
		if nErr != nil {
			continue
		}
		err = builder.SRVResource(dnsmessage.ResourceHeader{
			Name:  question.Name,
			Type:  dnsmessage.TypeSRV,
			Class: dnsmessage.ClassINET,
			TTL:   defaultAnswerTTL,
		}, dnsmessage.SRVResource{
			Priority: record.Priority,
			Weight:   record.Weight,
			Port:     record.Port,
			Target:   targetName,
		})
		if err != nil {
			return written, fmt.Errorf("append DNS service answer: %w", err)
		}
		written++
	}
	return written, nil
}

func ensureTrailingDot(name string) string {
	if strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}

func (s *ResolverService) qualifyQueryName(name string) string {
	trimmed := strings.TrimSuffix(strings.TrimSpace(name), ".")
	if trimmed == "" {
		return ""
	}

	// If the query already has a domain component, keep it unchanged.
	if strings.Contains(trimmed, ".") {
		return trimmed
	}

	resolver, ok := s.resolver.(interface{ PrimaryDomain() string })
	if !ok || resolver.PrimaryDomain() == "" {
		return trimmed
	}
	return trimmed + "." + resolver.PrimaryDomain()
}

func reverseLookupNameToIP(name string) (string, error) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")

	if before, ok := strings.CutSuffix(name, ".in-addr.arpa"); ok {
		remainder := before
		parts := strings.Split(remainder, ".")
		if len(parts) != 4 {
			return "", errors.New("invalid in-addr.arpa name")
		}
		for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
			parts[i], parts[j] = parts[j], parts[i]
		}
		return strings.Join(parts, "."), nil
	}

	if before, ok := strings.CutSuffix(name, ".ip6.arpa"); ok {
		remainder := before
		nibbles := strings.Split(remainder, ".")
		if len(nibbles) != 32 {
			return "", errors.New("invalid ip6.arpa name")
		}
		for i, j := 0, len(nibbles)-1; i < j; i, j = i+1, j-1 {
			nibbles[i], nibbles[j] = nibbles[j], nibbles[i]
		}
		hex := strings.Join(nibbles, "")
		ip := make([]string, 0, 8)
		for i := 0; i < 32; i += 4 {
			ip = append(ip, hex[i:i+4])
		}
		return strings.Join(ip, ":"), nil
	}

	return "", errors.New("unsupported PTR name")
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
