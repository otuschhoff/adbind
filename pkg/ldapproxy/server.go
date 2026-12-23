package ldapproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/ldapcert"
	"github.com/otuschhoff/adbind/pkg/ldappolicy"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

const (
	bufferCredit             = 2*MaxFrame + 16384
	maxSearchBases           = 64
	maxAllowedAttributes     = 128
	maxSearchBaseLen         = 4096
	maxSearchBaseRDNs        = 64
	maxNegativeCacheTTL      = 5 * time.Second
	certRenewalWarningWindow = 14 * 24 * time.Hour
)

// Server validates and serves protected LDAP proxy connections.
type Server struct {
	logger *logging.Logger

	bound         netip.Addr
	trusted       bool
	bases         []*ldap.DN
	attributes    []string
	allowed       map[string]bool
	tls           *tls.Config
	limits        netutil.Limits
	expires       time.Time
	warnOnce      sync.Once
	backend       *Backend
	cacheOptions  cacheOptions
	auth          *authenticator
	connectionsMu sync.Mutex
	connections   map[net.Conn]struct{}
	retired       bool
	// W06 has no directory backend. A private hook exercises asynchronous
	// cancellation/state invariants without advertising live forwarding.
	search func(context.Context, Query) error
}

// HasBackend reports whether the server has a directory read backend.
func (s *Server) HasBackend() bool { return s != nil && s.backend != nil }

// Prepare validates listener and proxy policy and creates an LDAP server.
func Prepare(appLogger *logging.Logger, listener config.EffectiveListener, policy config.EffectiveLDAPProxy, directory string, limits netutil.Limits) (*Server, error) {
	return PrepareWithBackend(appLogger, listener, policy, directory, limits, nil)
}

func validateProxyListenerPolicy(listener config.EffectiveListener, policy config.EffectiveLDAPProxy) (netip.Addr, error) {
	address, err := netip.ParseAddr(listener.Address)
	if err != nil || len(listener.Transports) != 1 || listener.Transports[0] != "tcp" || listener.TrustedLocal && !address.IsLoopback() {
		return netip.Addr{}, errors.New("LDAP requires a TCP listener and exclusively loopback trusted-local policy")
	}
	if len(policy.SearchBases) == 0 || len(policy.SearchBases) > maxSearchBases || len(policy.AllowedAttributes) == 0 || len(policy.AllowedAttributes) > maxAllowedAttributes {
		return netip.Addr{}, errors.New("LDAP requires bounded search bases and attributes")
	}
	if policy.NegativeTTL < 0 || policy.NegativeTTL > maxNegativeCacheTTL {
		return netip.Addr{}, errors.New("LDAP negative cache TTL must be between zero and five seconds")
	}
	return address, nil
}

// PrepareWithBackend creates an LDAP server using an explicit read backend.
func PrepareWithBackend(appLogger *logging.Logger, listener config.EffectiveListener, policy config.EffectiveLDAPProxy, directory string, limits netutil.Limits, backend *Backend) (*Server, error) {
	address, err := validateProxyListenerPolicy(listener, policy)
	if err != nil {
		return nil, err
	}
	s := &Server{logger: appLogger, bound: address, trusted: listener.TrustedLocal, allowed: make(map[string]bool), limits: limits.WithDefaults(), backend: backend}
	s.cacheOptions = cacheOptions{enabled: policy.CacheEnabled, negativeTTL: policy.NegativeTTL}
	if backend == nil {
		s.auth, err = newAuthenticator(appLogger, policy.Auth)
		if err != nil {
			return nil, err
		}
	}
	if policyErr := s.setSearchPolicy(policy); policyErr != nil {
		return nil, policyErr
	}
	opts := ldapcert.Options{Directory: directory, CertificateFile: listener.TLSCertificate, KeyFile: listener.TLSPrivateKey}
	if address.IsLoopback() {
		opts.LoopbackAddresses = []netip.Addr{address}
	}
	material, err := ldapcert.Provision(opts)
	if err != nil {
		return nil, fmt.Errorf("provision LDAP listener certificate: %w", err)
	}
	if backend != nil {
		s.auth, err = backend.configureAuth(policy.Auth)
		if err != nil {
			return nil, err
		}
		// Servers that share a backend must not share query-cache entries across policies.
		s.cacheOptions.generation = backend.cachePolicySequence.Add(1)
	}
	s.tls = material.TLSConfig()
	s.expires = material.Expires
	if appLogger != nil {
		appLogger.Infof("[LDAP-SVC] TLS certificate SHA256=%s expires=%s generated=%t", material.Fingerprint, material.Expires.UTC().Format(time.RFC3339), material.Generated)
	}
	if material.RenewalDue {
		s.warnRenewal()
	}
	return s, nil
}

func (s *Server) setSearchPolicy(policy config.EffectiveLDAPProxy) error {
	for _, value := range policy.SearchBases {
		dn, parseErr := ldap.ParseDN(value)
		if parseErr != nil || len(value) > maxSearchBaseLen || len(dn.RDNs) == 0 || len(dn.RDNs) > maxSearchBaseRDNs {
			return errors.New("invalid LDAP search base")
		}
		s.bases = append(s.bases, dn)
	}
	for _, value := range policy.AllowedAttributes {
		name := strings.ToLower(value)
		if !ldappolicy.AttributeName(name) || ldappolicy.SensitiveAttribute(name) || s.allowed[name] {
			return errors.New("invalid, duplicate or sensitive LDAP attribute policy")
		}
		s.attributes = append(s.attributes, name)
		s.allowed[name] = true
	}
	return nil
}

func (s *Server) warnRenewal() {
	s.warnOnce.Do(func() {
		if s.logger != nil {
			s.logger.Warnf("[LDAP-SVC] TLS certificate expires within 14 days; explicitly renew it and update client pins/trust")
		}
	})
}

type operation struct {
	cancel context.CancelFunc
	bind   bool
}
type connection struct {
	logger *logging.Logger

	server    *Server
	raw, conn net.Conn
	work      *netutil.Work
	local     bool
	trusted   bool
	secure    bool
	mu        sync.Mutex
	writeMu   sync.Mutex
	ops       map[int32]*operation
	pages     map[[32]byte]*pagePin
	user      *authorization
	forceLive bool
	workers   sync.WaitGroup
}

// Retire refuses new sessions and cancels existing sessions before an old
// configuration's authorization, caches and domain owners are disposed.
func (s *Server) Retire() {
	if s == nil {
		return
	}
	s.connectionsMu.Lock()
	defer s.connectionsMu.Unlock()
	s.retired = true
	for conn := range s.connections {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) && s.logger != nil {
			s.logger.Debugf("[LDAP-SVC] retiring connection close failed: %v", err)
		}
	}
}

// ServeConnection handles one admitted LDAP connection under bounded work.
func (s *Server) ServeConnection(raw net.Conn, work *netutil.Work) {
	if s == nil {
		if raw != nil {
			_ = raw.Close()
		}
		return
	}
	s.serveAuthorized(raw, work, nil)
}

func (s *Server) serveAuthorized(raw net.Conn, work *netutil.Work, user *authorization) {
	if raw == nil || work == nil {
		if user != nil {
			user.close()
		}
		if raw != nil {
			_ = raw.Close()
		}
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			s.logger.Errorf("[LDAP-SVC] recovered panic serving LDAP connection: %v", recovered)
			_ = raw.Close()
		}
	}()
	s.connectionsMu.Lock()
	if s.retired {
		s.connectionsMu.Unlock()
		if user != nil {
			user.close()
		}
		return
	}
	if s.connections == nil {
		s.connections = make(map[net.Conn]struct{})
	}
	s.connections[raw] = struct{}{}
	s.connectionsMu.Unlock()
	defer func() {
		s.connectionsMu.Lock()
		delete(s.connections, raw)
		s.connectionsMu.Unlock()
	}()
	c := &connection{
		logger: s.logger,
		server: s, raw: raw, conn: raw, work: work, local: trustedLocal(s.bound, raw.RemoteAddr(), true),
		ops: make(map[int32]*operation), pages: make(map[[32]byte]*pagePin), user: user,
	}
	c.trusted = c.local && s.trusted
	defer func() {
		c.clearAuthorization()
		c.workers.Wait()
	}()
	if !work.Acquire(bufferCredit) {
		s.logger.Debugf("[LDAP-SVC] connection buffer admission rejected")
		return
	}
	defer work.Release(bufferCredit)
	c.serveRequests()
}

func (c *connection) serveRequests() {
	for {
		idle := c.readIdleTimeout()
		if err := c.conn.SetReadDeadline(time.Now().Add(idle)); err != nil {
			return
		}
		frame, err := readFrame(c.conn)
		if err != nil {
			c.reportFrameError(err)
			return
		}
		req, err := message(frame)
		if err != nil {
			clear(frame)
			c.write(result(0, berTagExtendedResp, ldapResultProtocol, "invalid LDAPMessage", disconnectOID))
			return
		}
		c.mu.Lock()
		_, duplicate := c.ops[req.id]
		c.mu.Unlock()
		if duplicate {
			clear(frame)
			c.write(result(0, berTagExtendedResp, ldapResultProtocol, "duplicate outstanding message ID", disconnectOID))
			return
		}
		keep := c.dispatch(req)
		clear(frame)
		if !keep {
			return
		}
	}
}

func (c *connection) reportFrameError(err error) {
	var network net.Error
	if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, net.ErrClosed) && !errors.As(err, &network) {
		c.write(result(0, berTagExtendedResp, ldapResultProtocol, "malformed or oversized LDAP frame", disconnectOID))
	}
	if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		c.logger.Debugf("[LDAP-SVC] bounded frame read failed: %v", err)
	}
}

func (c *connection) readIdleTimeout() time.Duration {
	idle := c.work.Limits.IOTimeout
	c.mu.Lock()
	for _, op := range c.ops {
		if op.bind {
			idle += c.server.auth.policy.Deadline
			break
		}
	}
	c.mu.Unlock()
	return idle
}

func (c *connection) write(packet []byte) bool {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.writeLocked(packet)
}

func (c *connection) writeLocked(packet []byte) bool {
	if err := c.conn.SetWriteDeadline(time.Now().Add(c.work.Limits.IOTimeout)); err != nil {
		if closeErr := c.raw.Close(); closeErr != nil {
			c.logger.Warnf("Failed to close LDAP connection after write deadline failure")
		}
		return false
	}
	n, err := c.conn.Write(packet)
	if err != nil || n != len(packet) {
		if closeErr := c.raw.Close(); closeErr != nil {
			c.logger.Warnf("Failed to close LDAP connection after write failure")
		}
		return false
	}
	return true
}

func (c *connection) cancelOperations() {
	c.mu.Lock()
	for id, op := range c.ops {
		op.cancel()
		delete(c.ops, id)
	}
	pages := make([]*pagePin, 0, len(c.pages))
	for token, pin := range c.pages {
		pin.timer.Stop()
		pages = append(pages, pin)
		delete(c.pages, token)
	}
	c.mu.Unlock()
	for _, pin := range pages {
		c.work.Release(pageCredit)
		pin.result.close()
	}
}

func (c *connection) clearAuthorization() {
	c.cancelOperations()
	c.trusted = false
	c.mu.Lock()
	user := c.user
	c.user = nil
	c.mu.Unlock()
	if user != nil {
		if c.server.backend != nil && (user.credential == nil || !user.credential.valid()) {
			c.server.backend.InvalidateCache()
		}
		user.close()
	}
}

func (c *connection) dispatch(req request) bool {
	if req.op.tag == berTagUnbindRequest {
		return false
	}
	if req.op.tag == berTagAbandonRequest {
		return c.abandon(req)
	}
	if req.op.tag != berTagBindRequest && c.bindPending() {
		if req.op.tag == berTagSearchRequest {
			return c.write(result(req.id, berTagSearchDone, ldapResultBusy, "Bind is still pending", ""))
		}
		return c.write(result(req.id, berTagExtendedResp, ldapResultOperations, "Bind is still pending", ""))
	}
	responseTag := byte(0)
	switch req.op.tag {
	case berTagBindRequest:
		responseTag = berTagBindResponse
		c.clearAuthorization()
	case berTagSearchRequest:
		responseTag = berTagSearchDone
	case berTagExtendedReq:
		responseTag = berTagExtendedResp
	case berTagModifyRequest, berTagAddRequest, berTagDelRequest, berTagModifyDNReq, berTagCompareRequest:
		responseTag = req.op.tag + 1
	default:
		c.write(result(0, berTagExtendedResp, ldapResultProtocol, "unsupported LDAP operation", disconnectOID))
		return false
	}
	if req.controls && (req.op.tag != berTagSearchRequest || c.server.backend == nil) {
		return c.write(result(req.id, responseTag, ldapResultCritExt, "LDAP controls are not implemented", ""))
	}
	if req.op.tag == berTagExtendedReq {
		return c.extended(req)
	}
	if !c.local && !c.secure {
		return c.write(result(req.id, responseTag, ldapResultConfidentiality, "TLS is required for this listener", ""))
	}
	switch req.op.tag {
	case berTagBindRequest:
		return c.bind(req)
	case berTagSearchRequest:
		return c.searchRequest(req)
	default:
		return c.write(result(req.id, responseTag, ldapResultUnwilling, "LDAP writes and administrative operations are not supported", ""))
	}
}

func (c *connection) abandon(req request) bool {
	id, err := integer(req.op.data)
	if err != nil || id == 0 || req.controls {
		c.write(result(0, berTagExtendedResp, ldapResultProtocol, "invalid Abandon request", disconnectOID))
		return false
	}
	c.mu.Lock()
	if op := c.ops[id]; op != nil {
		op.cancel()
		delete(c.ops, id)
	}
	c.mu.Unlock()
	return true
}

func (c *connection) bindPending() bool {
	c.mu.Lock()
	pending := false
	for _, op := range c.ops {
		pending = pending || op.bind
	}
	c.mu.Unlock()
	return pending
}

func (c *connection) bind(req request) bool {
	const ldapVersion3 = 3
	version, rest, err := expected(req.op.data, berTagInteger)
	value, valueErr := integer(version)
	if err != nil || valueErr != nil || value != ldapVersion3 {
		return c.write(result(req.id, berTagBindResponse, ldapResultProtocol, "only LDAPv3 Bind is supported", ""))
	}
	name, rest, err := expected(rest, berTagOctetString)
	if err != nil {
		return c.write(result(req.id, berTagBindResponse, ldapResultProtocol, "invalid Bind name", ""))
	}
	username, err := text(name, maxBindNameLen)
	auth, rest, authErr := take(rest)
	if err != nil || authErr != nil || len(rest) != 0 {
		return c.write(result(req.id, berTagBindResponse, ldapResultProtocol, "invalid Bind request", ""))
	}
	if auth.tag != berTagContext0 {
		return c.write(result(req.id, berTagBindResponse, ldapResultAuthMethod, "inbound SASL authentication is not supported", ""))
	}
	if len(auth.data) > maxBindPasswordLen {
		return c.write(result(req.id, berTagBindResponse, ldapResultAdminLimit, "password length limit exceeded", ""))
	}
	if username == "" && len(auth.data) == 0 {
		if !c.local || !c.server.trusted {
			return c.write(result(req.id, berTagBindResponse, ldapResultInappAuth, "anonymous machine-query access is disabled for this connection", ""))
		}
		c.trusted = true
		return c.write(result(req.id, berTagBindResponse, ldapResultSuccess, "", ""))
	}
	if username == "" || len(auth.data) == 0 {
		return c.write(result(req.id, berTagBindResponse, ldapResultInvalidCrd, "unauthenticated password Bind is not permitted", ""))
	}
	return c.passwordBind(req.id, username, auth.data)
}

func (c *connection) extended(req request) bool {
	name, rest, err := expected(req.op.data, berTagContext0)
	if err != nil || len(rest) != 0 || string(name) != StartTLSOID {
		return c.write(result(req.id, berTagExtendedResp, ldapResultProtocol, "unsupported LDAP extended request", ""))
	}
	c.mu.Lock()
	busy := len(c.ops) != 0
	c.mu.Unlock()
	if c.secure || busy {
		return c.write(result(req.id, berTagExtendedResp, ldapResultOperations, "StartTLS requires plaintext and no outstanding operations", ""))
	}
	c.clearAuthorization()
	if !c.write(result(req.id, berTagExtendedResp, ldapResultSuccess, "", StartTLSOID)) {
		return false
	}
	secure := tls.Server(c.raw, c.server.tls.Clone())
	ctx, cancel := context.WithTimeout(c.work.Context, c.work.Limits.IOTimeout)
	defer cancel()
	if err := secure.SetDeadline(time.Now().Add(c.work.Limits.IOTimeout)); err != nil {
		return false
	}
	if err := secure.HandshakeContext(ctx); err != nil {
		c.logger.Debugf("[LDAP-SVC] StartTLS handshake failed: %v", err)
		return false
	}
	c.conn, c.secure, c.trusted = secure, true, c.local && c.server.trusted
	return secure.SetDeadline(time.Time{}) == nil
}

func (c *connection) searchRequest(req request) bool {
	q, err := decodeSearch(req)
	if err != nil {
		code, diagnostic := errorResult(err)
		return c.write(result(req.id, berTagSearchDone, code, diagnostic, ""))
	}
	if q.BaseDN == "" && q.Scope == 0 {
		return c.rootDSE(req.id, q)
	}
	c.mu.Lock()
	user := c.user
	c.mu.Unlock()
	if !c.trusted && user == nil {
		return c.write(result(req.id, berTagSearchDone, ldapResultInsuffAcc, "no authorized directory-query context", ""))
	}
	if restrictErr := c.server.restrict(&q); restrictErr != nil {
		code, diagnostic := errorResult(restrictErr)
		return c.write(result(req.id, berTagSearchDone, code, diagnostic, ""))
	}
	pin, _, err := c.takePage(&q)
	if err != nil {
		code, diagnostic := proxyError(err)
		return c.write(result(req.id, berTagSearchDone, code, diagnostic, ""))
	}
	credit := int64(bufferCredit)
	if c.server.backend != nil && (!c.server.cacheOptions.enabled || c.server.backend.cache == nil || !cacheEligible(q)) {
		credit = searchCredit
	}
	c.mu.Lock()
	busy := len(c.ops) >= maxInFlightOps
	c.mu.Unlock()
	if busy || !c.work.Acquire(credit) {
		if pin != nil {
			pin.result.close()
		}
		return c.write(result(req.id, berTagSearchDone, ldapResultBusy, "LDAP request admission limit exceeded", ""))
	}
	timeout := min(c.work.Limits.RequestTimeout, time.Duration(q.Time)*time.Second)
	ctx, cancel := context.WithTimeout(c.work.Context, timeout)
	op := &operation{cancel: cancel}
	c.mu.Lock()
	c.ops[req.id] = op
	c.mu.Unlock()
	c.workers.Go(func() {
		c.runSearchWorker(ctx, cancel, req.id, op, q, user, pin, credit)
	})
	return true
}

func (c *connection) runSearchWorker(
	ctx context.Context,
	cancel context.CancelFunc,
	id int32,
	op *operation,
	q Query,
	user *authorization,
	pin *pagePin,
	credit int64,
) {
	defer c.work.Release(credit)
	defer cancel()
	defer func() {
		if recover() != nil {
			c.recoverOpPanic(id, op, "search")
			if pin != nil {
				pin.result.close()
			}
		}
	}()
	c.completeSearch(ctx, id, op, q, user, pin)
}

func decodeSearch(req request) (Query, error) {
	q, err := query(req.op.data)
	if err == nil && req.controls {
		q.Page, err = pageControl(req.controlData)
	}
	return q, err
}

type searchOutcome struct {
	read        *readResult
	total       int
	code        uint16
	diagnostic  string
	requireLive bool
}

func (c *connection) forwardSearch(ctx context.Context, q Query, user *authorization, pin *pagePin) searchOutcome {
	var outcome searchOutcome
	if pin != nil {
		outcome.total = pin.total
	}
	if c.server.backend == nil {
		outcome.code, outcome.diagnostic = ldapResultUnavail, "directory search forwarding is not implemented (W07)"
		return outcome
	}
	var owner *readLease
	if pin != nil {
		owner = pin.result.lease
	}
	options := c.server.cacheOptions
	options.work = c.work
	read, err := c.server.backend.cachedRead(ctx, q, user, owner, options)
	outcome.read = read
	if err != nil {
		outcome.requireLive = errors.Is(err, errCredentialRebind)
		outcome.code, outcome.diagnostic = proxyError(err)
		if outcome.requireLive {
			outcome.code, outcome.diagnostic = ldapResultUnavail, errCredentialRebind.Error()
		}
		return outcome
	}
	outcome.total += len(read.result.Entries)
	if outcome.total > int(q.Size) {
		outcome.code, outcome.diagnostic = ldapResultSizeLimit, "paged result exceeds total requested size limit"
	}
	return outcome
}

func (c *connection) completeSearch(ctx context.Context, id int32, op *operation, q Query, user *authorization, pin *pagePin) {
	outcome := c.forwardSearch(ctx, q, user, pin)
	read, code, diagnostic := outcome.read, outcome.code, outcome.diagnostic
	retained := false
	defer func() {
		if read != nil && !retained {
			read.close()
		} else if read == nil && pin != nil {
			pin.result.close()
		}
	}()
	if c.server.search != nil {
		err := c.server.search(ctx, q)
		code, diagnostic = 0, ""
		if err != nil {
			code, diagnostic = errorResult(err)
		}
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ops[id] != op {
		return
	}
	delete(c.ops, id)
	if outcome.requireLive {
		c.forceLive = true
	}
	if ctx.Err() != nil {
		code, diagnostic = ldapResultTimeEx, "directory request deadline exceeded"
	}
	if code != 0 || read == nil {
		c.writeLocked(result(id, berTagSearchDone, code, diagnostic, ""))
		return
	}
	packet, pinned := c.encodeSearchPageLocked(id, q, read, outcome.total)
	if packet != nil {
		retained = pinned
		c.writeLocked(packet)
	}
}

func (c *connection) encodeSearchPageLocked(id int32, q Query, read *readResult, total int) ([]byte, bool) {
	cookie, err := c.pinPageLocked(q, read, total)
	if err != nil {
		code, diagnostic := proxyError(err)
		c.writeLocked(result(id, berTagSearchDone, code, diagnostic, ""))
		return nil, false
	}
	packet, err := searchResult(id, read.result, cookie)
	if err != nil {
		var token [32]byte
		copy(token[:], cookie)
		if pin := c.pages[token]; len(cookie) != 0 && pin != nil {
			pin.timer.Stop()
			delete(c.pages, token)
			c.work.Release(pageCredit)
		}
		code, diagnostic := proxyError(err)
		c.writeLocked(result(id, berTagSearchDone, code, diagnostic, ""))
		return nil, false
	}
	return packet, len(cookie) != 0
}

func (c *connection) rootDSE(id int32, q Query) bool {
	if q.Page != nil {
		return c.write(result(id, berTagSearchDone, ldapResultCritExt, "rootDSE does not support paging", ""))
	}
	filter, rest, err := take(q.Filter)
	if err != nil || len(rest) != 0 || filter.tag != berTagFilterPresent || !strings.EqualFold(string(filter.data), "objectClass") {
		return c.write(result(id, berTagSearchDone, ldapResultUnwilling, "rootDSE supports the objectClass presence filter only", ""))
	}
	attrs := map[string][]string{"objectclass": {"top"}, "supportedldapversion": {"3"}}
	if c.server.backend != nil {
		attrs["supportedcontrol"] = []string{ldap.ControlTypePaging}
	}
	for _, base := range c.server.bases {
		attrs["namingcontexts"] = append(attrs["namingcontexts"], base.String())
	}
	if !c.secure {
		attrs["supportedextension"] = []string{StartTLSOID}
	}
	names := q.Attributes
	if len(names) == 0 || slices.Contains(names, "*") || slices.Contains(names, "+") {
		names = []string{"objectClass", "supportedLDAPVersion", "supportedExtension", "supportedControl", "namingContexts"}
	}
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, berAppTagSearchEntry, nil, "SearchResultEntry")
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "objectName"))
	op.AppendChild(rootDSEAttributes(names, attrs, q.TypesOnly))
	packet := append(envelope(id, op).Bytes(), result(id, berTagSearchDone, ldapResultSuccess, "", "")...)
	if len(packet) > MaxFrame {
		return c.write(result(id, berTagSearchDone, ldapResultAdminLimit, "rootDSE response size limit exceeded", ""))
	}
	return c.write(packet)
}

func rootDSEAttributes(names []string, attrs map[string][]string, typesOnly bool) *ber.Packet {
	list := ber.NewSequence("attributes")
	seen := make(map[string]bool)
	for _, name := range names {
		canonical := strings.ToLower(name)
		if seen[canonical] {
			continue
		}
		seen[canonical] = true
		values, ok := attrs[canonical]
		if !ok {
			continue
		}
		attribute := ber.NewSequence("attribute")
		attribute.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "type"))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "values")
		if !typesOnly {
			for _, value := range values {
				set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, "value"))
			}
		}
		attribute.AppendChild(set)
		list.AppendChild(attribute)
	}
	return list
}
