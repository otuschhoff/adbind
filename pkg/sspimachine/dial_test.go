package sspimachine

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/ldap/v3"
)

type pipeDialer struct {
	conn  net.Conn
	calls atomic.Int32
}

func (d *pipeDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	d.calls.Add(1)
	return d.conn, nil
}

func bindReply(id int64, code int, token []byte) []byte {
	message := ber.NewSequence("LDAPMessage")
	message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
	response := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 1, nil, "BindResponse")
	response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), "code"))
	response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matched"))
	response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnostic"))
	if len(token) != 0 {
		credentials := ber.Encode(ber.ClassContext, ber.TypePrimitive, 7, nil, "credentials")
		credentials.Data.Write(token)
		response.AppendChild(credentials)
	}
	message.AppendChild(response)
	return message.Bytes()
}

func searchDone(id int64) []byte {
	message := ber.NewSequence("LDAPMessage")
	message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
	response := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 5, nil, "SearchDone")
	response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(0), "code"))
	response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matched"))
	response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnostic"))
	message.AppendChild(response)
	return message.Bytes()
}

func searchEntry(id int64, entry *ldap.Entry) []byte {
	message := ber.NewSequence("LDAPMessage")
	message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
	response := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "SearchEntry")
	response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, entry.DN, "DN"))
	attributes := ber.NewSequence("attributes")
	for _, attribute := range entry.Attributes {
		encoded := ber.NewSequence("attribute")
		encoded.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, attribute.Name, "name"))
		values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "values")
		for _, value := range attribute.Values {
			values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, "value"))
		}
		encoded.AppendChild(values)
		attributes.AppendChild(encoded)
	}
	response.AppendChild(attributes)
	message.AppendChild(response)
	return message.Bytes()
}

func readBind(conn net.Conn, expected int64) ([]byte, error) {
	packet, err := ber.ReadPacket(conn)
	if err != nil {
		return nil, err
	}
	if len(packet.Children) != 2 || packet.Children[0].Value != expected ||
		packet.Children[1].ClassType != ber.ClassApplication || packet.Children[1].Tag != 0 ||
		len(packet.Children[1].Children) != 3 || len(packet.Children[1].Children[2].Children) != 2 ||
		packet.Children[1].Children[2].Children[0].Value != "GSSAPI" {
		return nil, errors.New("unexpected machine SASL bind framing")
	}
	return bytes.Clone(packet.Children[1].Children[2].Children[1].Data.Bytes()), nil
}

func serveFakeMachine(conn net.Conn, source *fakeProvider, protection, failure string) error {
	for step := 1; step < source.session.iterations; step++ {
		if _, err := readBind(conn, int64(step)); err != nil {
			return err
		}
		code, reply := 14, []byte("synthetic-server-token")
		if failure == "premature-success" {
			code, reply = 0, nil
		}
		if _, err := conn.Write(bindReply(int64(step), code, reply)); err != nil {
			return err
		}
		if failure == "premature-success" {
			return nil
		}
	}
	final := int64(source.session.iterations)
	if _, err := readBind(conn, final); err != nil {
		return err
	}
	offer, err := source.session.peer.Wrap([]byte{7, 0x10, 0, 0}, false)
	if err != nil {
		return err
	}
	if failure == "tamper-offer" {
		offer[len(offer)-1] ^= 1
	}
	if _, writeOfferErr := conn.Write(bindReply(final, 14, offer)); writeOfferErr != nil {
		return writeOfferErr
	}
	if failure == "tamper-offer" {
		return nil
	}
	selection, err := readBind(conn, final+1)
	if err != nil {
		return err
	}
	plain, confidential, err := source.session.peer.Unwrap(selection)
	if err != nil || confidential || len(plain) != 4 || protection == "gss_seal" && plain[0] != 4 || protection == "tls" && plain[0] != 1 {
		return errors.Join(err, errors.New("invalid integrity-protected machine layer selection"))
	}
	code := 0
	if failure == "negative-final" {
		code = 49
	}
	if _, writeReplyErr := conn.Write(bindReply(final+1, code, nil)); writeReplyErr != nil {
		return writeReplyErr
	}
	if failure == "negative-final" {
		return nil
	}
	for query := range 3 {
		request, readErr := readFixtureQuery(conn, protection, source)
		if readErr != nil {
			return readErr
		}

		if request == nil {
			return errors.New("LDAP decoder returned no request")
		}
		expected := 2
		if query == 1 {
			expected = 3
		}
		if len(request.Children) != expected || request.Children[1].Tag != 3 {
			return errors.New("expected first application operation to be LDAP search")
		}
		if projectionErr := checkFixtureDirectorySearch(query, request.Children[1]); projectionErr != nil {
			return projectionErr
		}
		if query == 1 {
			controls := request.Children[2]
			if controls.ClassType != ber.ClassContext || controls.Tag != 0 || len(controls.Children) != 1 {
				return errors.New("machine-object lookup omitted its naming-context restriction")
			}
			control := controls.Children[0]
			if len(control.Children) != 2 || control.Children[0].Value != "1.2.840.113556.1.4.1339" || control.Children[1].Value != true {
				return errors.New("machine-object lookup requires the critical valueless AD domain-scope control")
			}
		}
		id, ok := request.Children[0].Value.(int64)
		if !ok {
			return errors.New("invalid LDAP message id")
		}
		reply := searchDone(id)
		if query < 2 {
			entry := fixtureMachineAccount()
			if query == 0 {
				entry = fixtureRootDSE(failure)
			} else if failure == "" {
				replaceAttribute(entry, "objectGUID;binary", []string{"ignored"})
				replaceAttribute(entry, "sAMAccountName", []string{"hOsT$"})
			}
			if failure == "wrong-account" && query == 1 {
				entry = ldap.NewEntry("CN=OTHER,DC=example,DC=test", map[string][]string{"sAMAccountName": {"OTHER$"}})
			}
			reply = append(searchEntry(id, entry), reply...)
		}
		if protection == "gss_seal" {
			token, wrapErr := source.session.peer.Wrap(reply, true)
			if wrapErr != nil {
				return wrapErr
			}
			size := len(token)
			if size > maxToken {
				return errors.New("sealed directory fixture exceeds the SSPI token bound")
			}
			reply = make([]byte, 4+len(token))
			binary.BigEndian.PutUint32(reply, uint32(size))
			copy(reply[4:], token)
		}
		_, err = conn.Write(reply)
		if err != nil {
			return err
		}
		if query == 0 && strings.HasPrefix(failure, "root-") || failure == "wrong-account" && query == 1 {
			break
		}
	}
	// Keep the connection alive until the client explicitly retires its owner.
	var one [1]byte
	_, err = conn.Read(one[:])
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	if err == nil {
		return errors.New("unexpected LDAP data after the final fixture response")
	}
	return err
}

func fixtureRootDSE(scenario string) *ldap.Entry {
	const base = "DC=example,DC=test"
	const host = "dc.example.test"
	const contextAttribute = "defaultNamingContext"
	const optionedContext = "defaultNamingContext;binary"
	const hostAttribute = "dnsHostName"
	const contextBound = 2048
	dn := ""
	attributes := map[string][]string{contextAttribute: {base}, hostAttribute: {host}}
	switch scenario {
	case "":
		// Unrequested attributes are not evidence in this narrow lookup.
		attributes[optionedContext] = []string{"ignored"}
		attributes["supportedControl"] = []string{"ignored"}
		const equivalent = `dc=\65xample,dc=TEST`
		attributes[contextAttribute] = []string{strings.Repeat(" ", contextBound-len(equivalent)) + equivalent}
		attributes[hostAttribute] = []string{"DC.EXAMPLE.TEST"}
	case "root-wrong-host":
		attributes[hostAttribute] = []string{"other.example.test"}
	case "root-oversize-host":
		const oversizeHostCopies = 5
		attributes[hostAttribute] = []string{strings.Repeat(host, oversizeHostCopies)}
	case "root-missing-host":
		delete(attributes, hostAttribute)
	case "root-duplicate-host":
		attributes["DNSHostname"] = []string{host}
	case "root-optioned-only":
		delete(attributes, contextAttribute)
		attributes[optionedContext] = []string{base}
	case "root-wrong-entry-dn":
		dn = base
	default:
		values := map[string][]string{
			"root-wrong-domain":      {"DC=other,DC=test"},
			"root-multi-value":       {base, base},
			"root-malformed-context": {"not-a-dn"},
			"root-oversize-context":  {strings.Repeat(" ", contextBound+1-len(base)) + base},
		}
		if override, ok := values[scenario]; ok {
			attributes[contextAttribute] = override
		}
	}
	return ldap.NewEntry(dn, attributes)
}

func checkFixtureDirectorySearch(query int, search *ber.Packet) error {
	if query >= 2 {
		return nil
	}
	base, scope := "", int64(ldap.ScopeBaseObject)
	attributes := []string{"defaultNamingContext", "dnsHostName"}
	if query == 1 {
		base, scope = "DC=example,DC=test", ldap.ScopeWholeSubtree
		attributes = []string{"objectClass", "objectGUID", "objectSid", "sAMAccountName", "userAccountControl"}
	}
	if len(search.Children) != 8 || search.Children[0].Value != base ||
		search.Children[1].Value != scope || search.Children[2].Value != int64(ldap.NeverDerefAliases) ||
		search.Children[3].Value != int64(1) || search.Children[4].Value != int64(2) || search.Children[5].Value != false {
		return fmt.Errorf("unexpected SSPI directory search limits or scope at operation %d", query)
	}
	if !slices.EqualFunc(search.Children[7].Children, attributes, func(field *ber.Packet, name string) bool {
		return field.Value == name
	}) {
		return fmt.Errorf("unexpected directory projection at operation %d; want %v", query, attributes)
	}
	return nil
}

func readFixtureQuery(conn io.Reader, protection string, source *fakeProvider) (*ber.Packet, error) {
	if protection == "tls" {
		return ber.ReadPacket(conn)
	}
	var size [4]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(size[:])
	if length == 0 || length > maxToken {
		return nil, errors.New("sealed LDAP query exceeds its frame bound")
	}
	token := make([]byte, length)
	if _, err := io.ReadFull(conn, token); err != nil {
		return nil, err
	}
	body, confidential, err := source.session.peer.Unwrap(token)
	if err != nil || !confidential {
		return nil, errors.Join(err, errors.New("LDAP query did not use confidentiality"))
	}
	return ber.ReadPacket(bytes.NewReader(body))
}

func TestSSPIMachineLDAPTLSAndSealedTransport(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		for _, iterations := range []int{2, 4} {
			t.Run(fmt.Sprintf("%s/%d", protection, iterations), func(t *testing.T) {
				opts, source := fakeMachine(t)
				opts.Protection, source.session.iterations = protection, iterations
				var cleanup error
				if iterations == 4 {
					cleanup = errors.New("synthetic native disposal failure")
					source.session.closeErr = cleanup
				}
				local, remote := net.Pipe()
				t.Cleanup(func() {
					if err := local.Close(); err != nil {
						t.Error(err)
					}
					if err := remote.Close(); err != nil {
						t.Error(err)
					}
				})
				if err := remote.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
					t.Fatal(err)
				}
				var trust *tls.Config
				server := remote
				url := "ldap://dc.example.test"
				if protection == "tls" {
					ca := testcert.NewAuthority(t, nil)
					cert := ca.Server(t, opts.DC, nil)
					roots := x509.NewCertPool()
					roots.AddCert(ca.Certificate)
					trust = &tls.Config{RootCAs: roots, ServerName: opts.DC, MinVersion: tls.VersionTLS12}
					server = tls.Server(remote, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
					url = "ldaps://dc.example.test"
				}
				done := make(chan error, 1)
				go func() { done <- serveFakeMachine(server, source, protection, "") }()
				var owner *Client
				dialer := &pipeDialer{conn: local, calls: atomic.Int32{}}
				conn, raw, err := dialWithFactory(t.Context(), opts, url, trust, dialer, true,
					func(ctx context.Context, options Options, state *tls.ConnectionState) (*Client, error) {
						if protection == "tls" && (state == nil || !state.HandshakeComplete || len(state.VerifiedChains) == 0) {
							t.Error("native context started before verified TLS")
						}
						var err error
						owner, err = acquire(ctx, options, state, source)
						return owner, err
					})
				if err != nil {
					t.Fatal(err)
				}
				if dialer.calls.Load() != 1 {
					t.Fatal("expected exactly one physical dial")
				}
				identity, identityErr := owner.Identity()
				if identityErr != nil || identity.ObjectGUID != fixtureMachineGUID || identity.ObjectSID != fixtureMachineSID {
					t.Fatalf("protected machine proof returned GUID=%q SID=%q: %v", identity.ObjectGUID, identity.ObjectSID, identityErr)
				}
				result, err := conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 1,
					false, "(objectClass=*)", []string{"highestCommittedUSN"}, nil))
				if err != nil || len(result.Entries) != 0 {
					t.Fatal("protected root-DSE operation failed", err)
				}
				if err := raw.Close(); !errors.Is(err, cleanup) {
					t.Fatal("native cleanup error was not surfaced", err)
				}
				if err := raw.Close(); !errors.Is(err, cleanup) {
					t.Fatal("duplicate close changed cleanup evidence", err)
				}
				if err := <-done; err != nil {
					t.Fatal("server exchange", err)
				}
				if source.session.closeCount != 1 {
					t.Fatal("LDAP closure did not free native owner exactly once")
				}
			})
		}
	}
}

func TestSSPIMachineBindFailuresNeverExposeConnection(t *testing.T) {
	for _, failure := range []string{
		"premature-success", "tamper-offer", "negative-final", "wrong-account",
		"root-wrong-domain", "root-wrong-host", "root-oversize-host", "root-missing-host", "root-duplicate-host",
		"root-multi-value", "root-malformed-context", "root-optioned-only", "root-oversize-context", "root-wrong-entry-dn",
	} {
		t.Run(failure, func(t *testing.T) {
			opts, source := fakeMachine(t)
			local, remote := net.Pipe()
			t.Cleanup(func() {
				if err := local.Close(); err != nil {
					t.Error(err)
				}
				if err := remote.Close(); err != nil {
					t.Error(err)
				}
			})
			if err := remote.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- serveFakeMachine(remote, source, "gss_seal", failure) }()
			dialer := &pipeDialer{conn: local, calls: atomic.Int32{}}
			conn, raw, err := dialWithFactory(t.Context(), opts, "ldap://dc.example.test", nil, dialer, true,
				func(ctx context.Context, opts Options, state *tls.ConnectionState) (*Client, error) {
					return acquire(ctx, opts, state, source)
				})
			if conn != nil || raw != nil || err == nil || source.session.closeCount != 1 || dialer.calls.Load() != 1 {
				t.Fatal("failed machine bind exposed connection or retained owner", err, source.session.closeCount)
			}
			if strings.HasPrefix(failure, "root-") {
				var protection *ldaptransport.ProtectionError
				if !errors.As(err, &protection) || protection.Host != opts.DC {
					t.Fatal("RootDSE failure lost protection classification or endpoint", err)
				}
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSSPIMachineDialValidatesBeforeNetwork(t *testing.T) {
	opts, _ := fakeMachine(t)
	dialer := &pipeDialer{}
	for _, url := range []string{"ldap://other.example.test", "ldaps://dc.example.test", "ldap://dc.example.test@other.test"} {
		conn, raw, err := dialWithFactory(t.Context(), opts, url, nil, dialer, true, New)
		if conn != nil || raw != nil || err == nil || dialer.calls.Load() != 0 {
			t.Fatal("invalid SSPI endpoint reached network", url, err)
		}
	}
}
