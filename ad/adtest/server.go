// Package adtest provides an in-process fake Active Directory LDAP/LDAPS
// server for downstream unit and integration tests without exposing
// go-ldap/ldap/v3 or asn1-ber types in its public API.
package adtest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	ldapwire "github.com/otuschhoff/ldap/v3"
)

const (
	defaultDCHostname        = "dc.example.test"
	defaultNamingContext     = "DC=example,DC=test"
	defaultConfigNC          = "CN=Configuration,DC=example,DC=test"
	pagingControlOID         = "1.2.840.113556.1.4.319"
	connDeadline             = 15 * time.Second
	ldapTagBindRequest       = 0
	ldapTagBindResponse      = 1
	ldapTagUnbindRequest     = 2
	ldapTagSearchRequest     = 3
	ldapTagSearchEntry       = 4
	ldapTagSearchDone        = 5
	ldapTagSearchRef         = 19
	ldapTagExtendedRequest   = 23
	ldapTagExtendedResponse  = 24
	ldapTagServerSASLCred    = 7
	ldapTagControls          = 0
	ldapTagBindSASL          = 3
	ldapResultSASLInProgress = 14
	startTLSOID              = "1.3.6.1.4.1.1466.20037"
	minSearchChildren        = 8
	minMessageChildren       = 2
	maxMessageChildren       = 3
	searchReplyOverhead      = 2
	minBindDNChildren        = 2
	minBindAuthChildren      = 3
	minSASLCredChildren      = 2
	testCertValidity         = 24 * time.Hour
	leafCertSerial           = 2
)

// Options configures a fake LDAP/LDAPS domain controller [Server].
type Options struct {
	// DNSNames sets the SAN DNS names on the generated server TLS certificate.
	// Defaults to ["dc.example.test"] when empty.
	DNSNames []string
	// Plaintext disables TLS on accepted connections (for plaintext/SASL tests).
	Plaintext bool
	// StartTLS accepts a plaintext connection and upgrades to TLS upon receiving
	// an LDAP StartTLS extended request (1.3.6.1.4.1.1466.20037), matching
	// adclient.Client's default Protection="tls" flow.
	StartTLS bool
	// ClientCAs optionally configures client CA trust roots for mTLS tests.
	ClientCAs *x509.CertPool
	// ClientAuth optionally configures the TLS client authentication policy.
	ClientAuth tls.ClientAuthType
	// RootDSE overrides the default RootDSE entry returned for empty-base
	// ScopeBaseObject searches when SearchHandler is nil.
	RootDSE *adldap.Entry
	// BindHandler optionally inspects or rejects bind requests. When nil, all
	// binds succeed with ResultCode 0.
	BindHandler func(context.Context, BindRequest) BindReply
	// SearchHandler handles LDAP search requests. When nil, empty-base
	// ScopeBaseObject searches return RootDSE and other searches return empty.
	SearchHandler func(context.Context, SearchQuery) SearchReply
}

// BindRequest describes an incoming LDAP bind request.
type BindRequest struct {
	DN               string
	Mechanism        string
	Credentials      []byte
	PeerCertificates []*x509.Certificate
}

// BindReply specifies the LDAP bind response returned to the client.
type BindReply struct {
	ResultCode        uint16
	ServerSASLCreds   []byte
	DiagnosticMessage string
}

// SearchQuery describes a decoded incoming LDAP search request.
type SearchQuery struct {
	BaseDN       string
	Scope        adldap.SearchScope
	DerefAliases adldap.DerefAliases
	SizeLimit    int
	TimeLimit    int
	TypesOnly    bool
	Filter       string
	Attributes   []string
	Controls     []adldap.SearchControl
}

// SearchReply specifies the entries, referrals, controls, delay, and result
// code returned for a search request.
type SearchReply struct {
	Entries           []adldap.Entry
	Referrals         []string
	ResultCode        uint16
	DiagnosticMessage string
	Controls          []adldap.SearchControl
	Delay             time.Duration
}

// Server is a self-contained in-process fake LDAP/LDAPS server for tests.
type Server struct {
	t           testing.TB
	opts        Options
	caPEM       []byte
	trust       *adldap.Trust
	tlsConfig   *tls.Config
	defaultRoot adldap.Entry

	mu          sync.Mutex
	closed      bool
	stop        chan struct{}
	connections map[net.Conn]struct{}
	listeners   []net.Listener
	requests    []SearchQuery
	workers     sync.WaitGroup
	bindCount   atomic.Int32
	connCount   atomic.Int32
}

// New creates a fake LDAP/LDAPS server with a freshly generated test CA and
// leaf certificate, registering cleanup via t.Cleanup.
func New(t testing.TB, opts Options) *Server {
	t.Helper()
	if opts.Plaintext && opts.StartTLS {
		t.Fatal("adtest.New: Plaintext and StartTLS are mutually exclusive")
	}
	dnsNames := slices.Clone(opts.DNSNames)
	if len(dnsNames) == 0 {
		dnsNames = []string{defaultDCHostname}
	}
	caPEM, tlsCfg, trust := generateTestTLS(t, dnsNames)
	if opts.ClientCAs != nil {
		tlsCfg.ClientCAs = opts.ClientCAs
	}
	if opts.ClientAuth != tls.NoClientCert {
		tlsCfg.ClientAuth = opts.ClientAuth
	}
	root := defaultRootDSE(dnsNames[0])
	if opts.RootDSE != nil {
		root = cloneEntry(*opts.RootDSE)
	}
	s := &Server{
		t:           t,
		opts:        opts,
		caPEM:       caPEM,
		trust:       trust,
		tlsConfig:   tlsCfg,
		defaultRoot: root,
		stop:        make(chan struct{}),
		connections: make(map[net.Conn]struct{}),
	}
	t.Cleanup(s.Close)
	return s
}

// NewEntry builds an [adldap.Entry] from a DN and map of string attribute
// values in deterministic attribute-name order.
func NewEntry(dn string, attrs map[string][]string) adldap.Entry {
	names := make([]string, 0, len(attrs))
	for name := range attrs {
		names = append(names, name)
	}
	slices.Sort(names)
	out := adldap.Entry{
		DN:         dn,
		Attributes: make([]adldap.Attribute, 0, len(names)),
	}
	for _, name := range names {
		vals := attrs[name]
		raw := make([][]byte, len(vals))
		for i, v := range vals {
			raw[i] = []byte(v)
		}
		out.Attributes = append(out.Attributes, adldap.Attribute{Name: name, Values: raw})
	}
	return out
}

// CACertPEM returns a caller-owned copy of the server's PEM-encoded test CA.
func (s *Server) CACertPEM() []byte {
	return slices.Clone(s.caPEM)
}

// Trust returns an [*adldap.Trust] snapshot trusting this server's test CA.
func (s *Server) Trust() *adldap.Trust {
	return s.trust
}

// DialContext opens an in-memory connection to the fake LDAP server.
func (s *Server) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the caller's context error.
	}
	left, right := net.Pipe()
	if err := s.serveConn(right); err != nil {
		_ = left.Close()
		_ = right.Close()
		return nil, err
	}
	return left, nil
}

// Listen starts a loopback TCP listener on 127.0.0.1:0 and returns its
// host:port address. The listener is closed automatically on [Server.Close].
func (s *Server) Listen() string {
	s.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		s.t.Fatal(err)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ln.Close()
		s.t.Fatal("adtest server already closed")
	}
	s.listeners = append(s.listeners, ln)
	s.workers.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.workers.Done()
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			if serveErr := s.serveConn(conn); serveErr != nil {
				_ = conn.Close()
				return
			}
		}
	}()
	return ln.Addr().String()
}

// Requests returns a detached snapshot of all search queries received by s.
func (s *Server) Requests() []SearchQuery {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SearchQuery, len(s.requests))
	for i, q := range s.requests {
		q.Attributes = slices.Clone(q.Attributes)
		q.Controls = cloneControls(q.Controls)
		out[i] = q
	}
	return out
}

// BindCount returns the number of LDAP bind requests received by s.
func (s *Server) BindCount() int { return int(s.bindCount.Load()) }

// ConnectionCount returns the number of connections accepted by s.
func (s *Server) ConnectionCount() int { return int(s.connCount.Load()) }

// Close shuts down all listeners and active connections and waits for workers.
func (s *Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	close(s.stop)
	for _, ln := range s.listeners {
		_ = ln.Close()
	}
	for conn := range s.connections {
		_ = conn.Close()
	}
	s.mu.Unlock()
	s.workers.Wait()
}

func (s *Server) serveConn(raw net.Conn) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	s.connections[raw] = struct{}{}
	s.workers.Add(1)
	s.mu.Unlock()
	s.connCount.Add(1)
	go s.runConn(raw)
	return nil
}

func (s *Server) runConn(raw net.Conn) {
	defer s.workers.Done()
	defer func() {
		_ = raw.Close()
		s.mu.Lock()
		delete(s.connections, raw)
		s.mu.Unlock()
	}()

	conn := raw
	if !s.opts.Plaintext && !s.opts.StartTLS {
		secure := tls.Server(raw, s.tlsConfig.Clone())
		_ = raw.SetDeadline(time.Now().Add(connDeadline))
		if err := secure.Handshake(); err != nil {
			return
		}
		_ = raw.SetDeadline(time.Time{})
		conn = secure
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-s.stop:
			cancel()
			_ = raw.Close()
		case <-ctx.Done():
		}
	}()

	saslStep := 0
	for {
		nextConn, keepGoing := s.handleOne(ctx, conn, &saslStep)
		if !keepGoing {
			return
		}
		conn = nextConn
	}
}

func (s *Server) handleOne(ctx context.Context, conn net.Conn, saslStep *int) (net.Conn, bool) {
	packet, err := ber.ReadPacket(conn)
	if err != nil {
		return conn, false
	}
	if len(packet.Children) < minMessageChildren || len(packet.Children) > maxMessageChildren {
		return conn, false
	}
	msgID, ok := packet.Children[0].Value.(int64)
	if !ok {
		return conn, false
	}
	op := packet.Children[1]
	_, isTLS := conn.(*tls.Conn)
	switch uint64(op.Tag) {
	case ldapTagUnbindRequest:
		return conn, false
	case ldapTagBindRequest:
		if s.opts.StartTLS && !isTLS {
			reply := BindReply{
				ResultCode:        uint16(ldapwire.LDAPResultConfidentialityRequired),
				DiagnosticMessage: "StartTLS required before bind",
			}
			_ = writePackets(conn, [][]byte{encodeBindResponse(msgID, reply)})
			return conn, false
		}
		return conn, writePackets(conn, s.handleBind(ctx, conn, msgID, op, saslStep))
	case ldapTagExtendedRequest:
		return s.handleExtended(conn, msgID, op, isTLS)
	case ldapTagSearchRequest:
		if s.opts.StartTLS && !isTLS {
			_ = writePackets(conn, [][]byte{
				encodeSearchDone(msgID, uint16(ldapwire.LDAPResultConfidentialityRequired), "StartTLS required before search", nil),
			})
			return conn, false
		}
		var controlsPacket *ber.Packet
		if len(packet.Children) == maxMessageChildren && packet.Children[2].Tag == ldapTagControls {
			controlsPacket = packet.Children[2]
		}
		return conn, writePackets(conn, s.handleSearch(ctx, msgID, op, controlsPacket))
	default:
		return conn, false
	}
}

func (s *Server) handleExtended(conn net.Conn, msgID int64, op *ber.Packet, isTLS bool) (net.Conn, bool) {
	if !s.opts.StartTLS || len(op.Children) == 0 || op.Children[0].Data.String() != startTLSOID {
		resp := encodeExtendedResponse(msgID, int64(ldapwire.LDAPResultProtocolError), "unsupported extended operation")
		_ = writePackets(conn, [][]byte{resp})
		return conn, false
	}
	if isTLS {
		resp := encodeExtendedResponse(msgID, int64(ldapwire.LDAPResultOperationsError), "TLS already established")
		_ = writePackets(conn, [][]byte{resp})
		return conn, false
	}
	if !writePackets(conn, [][]byte{encodeExtendedResponse(msgID, 0, "")}) {
		return conn, false
	}
	secure := tls.Server(conn, s.tlsConfig.Clone())
	_ = conn.SetDeadline(time.Now().Add(connDeadline))
	if err := secure.Handshake(); err != nil {
		return conn, false
	}
	_ = conn.SetDeadline(time.Time{})
	return secure, true
}

func encodeExtendedResponse(msgID, resultCode int64, diag string) []byte {
	resp := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldapTagExtendedResponse, nil, "extendedResp")
	resp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, resultCode, "resultCode"))
	resp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	resp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, diag, "diagnosticMessage"))
	return encodeEnvelope(msgID, resp, nil)
}

func (s *Server) handleBind(ctx context.Context, conn net.Conn, msgID int64, op *ber.Packet, saslStep *int) [][]byte {
	s.bindCount.Add(1)
	req := decodeBindRequest(op)
	if tlsConn, ok := conn.(*tls.Conn); ok {
		req.PeerCertificates = slices.Clone(tlsConn.ConnectionState().PeerCertificates)
	}
	var reply BindReply
	if s.opts.BindHandler != nil {
		reply = s.opts.BindHandler(ctx, req)
	} else if req.Mechanism == "GSSAPI" {
		switch *saslStep {
		case 0:
			reply = BindReply{ResultCode: ldapResultSASLInProgress, ServerSASLCreds: []byte("mutual")}
		case 1:
			reply = BindReply{ResultCode: ldapResultSASLInProgress, ServerSASLCreds: []byte("layers")}
		default:
			reply = BindReply{ResultCode: 0}
		}
		*saslStep++
	}
	return [][]byte{encodeBindResponse(msgID, reply)}
}

func (s *Server) handleSearch(ctx context.Context, msgID int64, op, controlsPacket *ber.Packet) [][]byte {
	query, err := decodeSearchQuery(op, controlsPacket)
	if err != nil {
		return [][]byte{encodeSearchDone(msgID, uint16(ldapwire.LDAPResultProtocolError), err.Error(), nil)}
	}
	s.recordQuery(query)

	var reply SearchReply
	if s.opts.SearchHandler != nil {
		reply = s.opts.SearchHandler(ctx, query)
	} else if query.BaseDN == "" && query.Scope == adldap.ScopeBaseObject {
		reply.Entries = []adldap.Entry{cloneEntry(s.defaultRoot)}
	}

	if reply.Delay > 0 {
		timer := time.NewTimer(reply.Delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return nil
		}
	}

	packets := make([][]byte, 0, len(reply.Entries)+searchReplyOverhead)
	for _, entry := range reply.Entries {
		packets = append(packets, encodeSearchEntry(msgID, entry))
	}
	if len(reply.Referrals) > 0 {
		packets = append(packets, encodeSearchReference(msgID, reply.Referrals))
	}
	respControls := reply.Controls
	if hasControlOID(query.Controls, pagingControlOID) && !hasControlOID(respControls, pagingControlOID) {
		respControls = append(cloneControls(respControls), emptyPagingResponseControl())
	}
	packets = append(packets, encodeSearchDone(msgID, reply.ResultCode, reply.DiagnosticMessage, respControls))
	return packets
}

func (s *Server) recordQuery(query SearchQuery) {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := query
	copied.Attributes = slices.Clone(query.Attributes)
	copied.Controls = cloneControls(query.Controls)
	s.requests = append(s.requests, copied)
}

func writePackets(conn net.Conn, packets [][]byte) bool {
	if len(packets) == 0 {
		return false
	}
	for _, body := range packets {
		if _, err := io.Copy(conn, bytes.NewReader(body)); err != nil {
			return false
		}
	}
	return true
}

func decodeBindRequest(op *ber.Packet) BindRequest {
	var req BindRequest
	if len(op.Children) >= minBindDNChildren {
		req.DN = op.Children[1].Data.String()
	}
	if len(op.Children) < minBindAuthChildren {
		return req
	}
	auth := op.Children[2]
	if auth.Tag != ldapTagBindSASL || len(auth.Children) == 0 {
		req.Credentials = slices.Clone(auth.ByteValue)
		return req
	}
	req.Mechanism = auth.Children[0].Data.String()
	if len(auth.Children) >= minSASLCredChildren {
		req.Credentials = slices.Clone(auth.Children[1].ByteValue)
	}
	return req
}

func decodeSearchQuery(op, controlsPacket *ber.Packet) (SearchQuery, error) {
	if len(op.Children) < minSearchChildren {
		return SearchQuery{}, errors.New("malformed LDAP search request")
	}
	filter, err := ldapwire.DecompileFilter(op.Children[6])
	if err != nil {
		return SearchQuery{}, errors.New("malformed LDAP search filter")
	}
	attrs := make([]string, 0, len(op.Children[7].Children))
	for _, child := range op.Children[7].Children {
		attrs = append(attrs, child.Data.String())
	}
	q := SearchQuery{
		BaseDN:       op.Children[0].Data.String(),
		Scope:        adldap.SearchScope(berInt64(op.Children[1])),
		DerefAliases: adldap.DerefAliases(berInt64(op.Children[2])),
		SizeLimit:    int(berInt64(op.Children[3])),
		TimeLimit:    int(berInt64(op.Children[4])),
		TypesOnly:    berBool(op.Children[5]),
		Filter:       filter,
		Attributes:   attrs,
		Controls:     decodeControls(controlsPacket),
	}
	return q, nil
}

func decodeControls(packet *ber.Packet) []adldap.SearchControl {
	if packet == nil || len(packet.Children) == 0 {
		return nil
	}
	out := make([]adldap.SearchControl, 0, len(packet.Children))
	for _, child := range packet.Children {
		if len(child.Children) == 0 {
			continue
		}
		ctrl := adldap.SearchControl{
			OID: child.Children[0].Data.String(),
		}
		for _, field := range child.Children[1:] {
			switch uint64(field.Tag) {
			case uint64(ber.TagBoolean):
				ctrl.Criticality = berBool(field)
			case uint64(ber.TagOctetString):
				ctrl.Value = slices.Clone(field.ByteValue)
			}
		}
		out = append(out, ctrl)
	}
	return out
}

func encodeEnvelope(msgID int64, op *ber.Packet, controls []adldap.SearchControl) []byte {
	msg := ber.NewSequence("LDAPMessage")
	msg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "id"))
	msg.AppendChild(op)
	if len(controls) > 0 {
		ctrls := ber.Encode(ber.ClassContext, ber.TypeConstructed, ldapTagControls, nil, "controls")
		for _, c := range controls {
			seq := ber.NewSequence("control")
			seq.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, c.OID, "oid"))
			if c.Criticality {
				seq.AppendChild(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, true, "criticality"))
			}
			if c.Value != nil {
				seq.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(c.Value), "value"))
			}
			ctrls.AppendChild(seq)
		}
		msg.AppendChild(ctrls)
	}
	return msg.Bytes()
}

func encodeBindResponse(msgID int64, reply BindReply) []byte {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldapTagBindResponse, nil, "bindResponse")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(reply.ResultCode), "resultCode"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, reply.DiagnosticMessage, "diagnosticMessage"))
	if len(reply.ServerSASLCreds) > 0 {
		op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, ldapTagServerSASLCred, string(reply.ServerSASLCreds), "serverSaslCreds"))
	}
	return encodeEnvelope(msgID, op, nil)
}

func encodeSearchEntry(msgID int64, entry adldap.Entry) []byte {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldapTagSearchEntry, nil, "searchResEntry")
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, entry.DN, "objectName"))
	attrs := ber.NewSequence("attributes")
	for _, attr := range entry.Attributes {
		seq := ber.NewSequence("partialAttribute")
		seq.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, attr.Name, "type"))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "vals")
		for _, val := range attr.Values {
			set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(val), "val"))
		}
		seq.AppendChild(set)
		attrs.AppendChild(seq)
	}
	op.AppendChild(attrs)
	return encodeEnvelope(msgID, op, nil)
}

func encodeSearchReference(msgID int64, referrals []string) []byte {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldapTagSearchRef, nil, "searchResRef")
	for _, ref := range referrals {
		op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, ref, "uri"))
	}
	return encodeEnvelope(msgID, op, nil)
}

func encodeSearchDone(msgID int64, code uint16, diag string, controls []adldap.SearchControl) []byte {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldapTagSearchDone, nil, "searchResDone")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), "resultCode"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, diag, "diagnosticMessage"))
	return encodeEnvelope(msgID, op, controls)
}

type pagingControlValue struct {
	Size   int
	Cookie []byte
}

func emptyPagingResponseControl() adldap.SearchControl {
	val, _ := asn1.Marshal(pagingControlValue{Size: 0, Cookie: []byte{}})
	return adldap.SearchControl{
		OID:   pagingControlOID,
		Value: val,
	}
}

func hasControlOID(controls []adldap.SearchControl, oid string) bool {
	for _, c := range controls {
		if c.OID == oid {
			return true
		}
	}
	return false
}

func defaultRootDSE(hostname string) adldap.Entry {
	return NewEntry("", map[string][]string{
		schema.RootDSEDefaultNamingContext:       {defaultNamingContext},
		schema.RootDSEConfigurationNamingContext: {defaultConfigNC},
		schema.RootDSERootDomainNamingContext:    {defaultNamingContext},
		schema.RootDSEDNSHostName:                {hostname},
	})
}

func generateTestTLS(t testing.TB, dnsNames []string) ([]byte, *tls.Config, *adldap.Trust) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "adtest synthetic CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(testCertValidity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(leafCertSerial),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(testCertValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	trust, err := adldap.NewTrustFromPEM(adldap.TrustPolicy{}, caPEM)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  key,
		}},
	}
	return caPEM, tlsCfg, trust
}

func cloneEntry(in adldap.Entry) adldap.Entry {
	out := adldap.Entry{
		DN:         in.DN,
		Attributes: make([]adldap.Attribute, len(in.Attributes)),
	}
	for i, attr := range in.Attributes {
		vals := make([][]byte, len(attr.Values))
		for j, v := range attr.Values {
			vals[j] = slices.Clone(v)
		}
		out.Attributes[i] = adldap.Attribute{Name: attr.Name, Values: vals}
	}
	return out
}

func cloneControls(in []adldap.SearchControl) []adldap.SearchControl {
	if len(in) == 0 {
		return nil
	}
	out := make([]adldap.SearchControl, len(in))
	for i, c := range in {
		c.Value = slices.Clone(c.Value)
		out[i] = c
	}
	return out
}

func berInt64(p *ber.Packet) int64 {
	if v, ok := p.Value.(int64); ok {
		return v
	}
	if v, ok := p.Value.(uint64); ok {
		return int64(v) //nolint:gosec // Synthetic test BER integer.
	}
	return 0
}

func berBool(p *ber.Packet) bool {
	if v, ok := p.Value.(bool); ok {
		return v
	}
	return len(p.ByteValue) > 0 && p.ByteValue[0] != 0
}
