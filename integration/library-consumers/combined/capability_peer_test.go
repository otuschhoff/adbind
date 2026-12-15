package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/ldap/v3"
)

const (
	capabilityBase    = "DC=example,DC=test"
	capabilityEntries = 1200
)

type capabilityBlock struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

type capabilityPeer struct {
	t          *testing.T
	host       string
	endpoint   adclient.Endpoint
	tls        *tls.Config
	cert       []byte
	protection string
	dials      atomic.Int32
	searches   atomic.Int32
	controls   atomic.Int32
	mu         sync.Mutex
	sockets    map[net.Conn]bool
	blocks     map[string]*capabilityBlock
	workers    sync.WaitGroup
	stop       chan struct{}
}

func newCapabilityPeer(t *testing.T, label, protection string) *capabilityPeer {
	t.Helper()
	host := "dc-" + label + ".example.test"
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic read capability fixture"},
		DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	address, port := "192.0.2.11", uint16(1389)
	if label == "b" {
		address, port = "192.0.2.12", 2389
	}
	peer := &capabilityPeer{
		t: t, host: host, protection: protection,
		endpoint: adclient.Endpoint{Hostname: host, Port: port, Addresses: []netip.Addr{netip.MustParseAddr(address)}},
		cert:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		tls:      &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}},
		sockets:  make(map[net.Conn]bool), blocks: make(map[string]*capabilityBlock), stop: make(chan struct{}),
	}
	t.Cleanup(func() {
		close(peer.stop)
		peer.mu.Lock()
		for socket := range peer.sockets {
			_ = socket.Close()
		}
		peer.mu.Unlock()
		peer.workers.Wait()
	})
	return peer
}

func (peer *capabilityPeer) block(filter string) *capabilityBlock {
	peer.mu.Lock()
	defer peer.mu.Unlock()
	block := &capabilityBlock{entered: make(chan struct{}), release: make(chan struct{})}
	peer.blocks[filter] = block
	return block
}

func (peer *capabilityPeer) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if network != "tcp" || address != net.JoinHostPort(peer.endpoint.Addresses[0].String(), strconv.Itoa(int(peer.endpoint.Port))) {
		return nil, fmt.Errorf("unexpected synthetic numeric route %s %s", network, address)
	}
	left, right := net.Pipe()
	peer.dials.Add(1)
	peer.mu.Lock()
	peer.sockets[right] = true
	peer.workers.Add(1)
	peer.mu.Unlock()
	go func() {
		defer peer.workers.Done()
		defer func() {
			_ = right.Close()
			peer.mu.Lock()
			delete(peer.sockets, right)
			peer.mu.Unlock()
		}()
		peer.serve(right)
	}()
	return left, nil
}

func capabilityEnvelope(id int64, operation *ber.Packet) *ber.Packet {
	result := ber.NewSequence("")
	result.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	result.AppendChild(operation)
	return result
}

func capabilityResult(id int64, tag ber.Tag, code int64, token string, page *ldap.ControlPaging) []byte {
	result := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	result.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
	result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	if token != "" {
		result.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 7, token, ""))
	}
	message := capabilityEnvelope(id, result)
	if page != nil {
		controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
		controls.AppendChild(page.Encode())
		message.AppendChild(controls)
	}
	return message.Bytes()
}

func capabilityEntry(id int64, dn string, attributes map[string][]byte) []byte {
	entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "")
	entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, ""))
	attrs := ber.NewSequence("")
	names := make([]string, 0, len(attributes))
	for name := range attributes {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		attr := ber.NewSequence("")
		attr.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, ""))
		values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
		values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(attributes[name]), ""))
		attr.AppendChild(values)
		attrs.AppendChild(attr)
	}
	entry.AppendChild(attrs)
	return capabilityEnvelope(id, entry).Bytes()
}

func (peer *capabilityPeer) serve(raw net.Conn) {
	if err := raw.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		peer.t.Error(err)
		return
	}
	stream := raw
	if peer.protection == "tls" {
		stream = peer.startTLS(raw)
		if stream == nil {
			return
		}
	}
	for step, token := range []string{"mutual", "layers", ""} {
		request, err := ber.ReadPacket(stream)
		if err != nil {
			return
		}
		if request.Children[1].Tag != ldap.ApplicationBindRequest {
			peer.t.Error("expected scoped synthetic SASL bind")
			return
		}
		code := int64(ldap.LDAPResultSaslBindInProgress)
		if step == 2 {
			code = 0
		}
		id, ok := request.Children[0].Value.(int64)
		if !ok {
			peer.t.Error("expected integer synthetic SASL message ID")
			return
		}
		if _, err := stream.Write(capabilityResult(id, ldap.ApplicationBindResponse, code, token, nil)); err != nil {
			return
		}
	}
	for {
		request, err := peer.read(stream)
		if err != nil || request.Children[1].Tag == ldap.ApplicationUnbindRequest {
			return
		}
		if request.Children[1].Tag != ldap.ApplicationSearchRequest {
			peer.t.Error("expected complete synthetic LDAP read")
			return
		}
		peer.searches.Add(1)
		body, err := peer.reply(request)
		if err != nil {
			peer.t.Error(err)
			return
		}
		if peer.protection == "gss_seal" {
			var records []byte
			for len(body) > 0 {
				size := min(len(body), 32768)
				record := make([]byte, 5+size)
				binary.BigEndian.PutUint32(record, uint32(size+1))
				record[4] = 0xa5
				copy(record[5:], body[:size])
				records = append(records, record...)
				body = body[size:]
			}
			body = records
		}
		if _, err := stream.Write(body); err != nil {
			return
		}
	}
}

func (peer *capabilityPeer) startTLS(raw net.Conn) net.Conn {
	request, err := ber.ReadPacket(raw)
	if err != nil {
		return nil
	}
	if request.Children[1].Tag != ldap.ApplicationExtendedRequest {
		peer.t.Error("expected synthetic StartTLS request")
		return nil
	}
	id, ok := request.Children[0].Value.(int64)
	if !ok {
		peer.t.Error("expected integer synthetic StartTLS message ID")
		return nil
	}
	if _, err := raw.Write(capabilityResult(id, ldap.ApplicationExtendedResponse, 0, "", nil)); err != nil {
		return nil
	}
	secure := tls.Server(raw, peer.tls)
	if err := secure.Handshake(); err != nil {
		return nil
	}
	return secure
}

func (peer *capabilityPeer) read(stream net.Conn) (*ber.Packet, error) {
	if peer.protection != "gss_seal" {
		return ber.ReadPacket(stream)
	}
	var header [4]byte
	if _, err := io.ReadFull(stream, header[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size < 2 || size > 65536 {
		return nil, errors.New("invalid bounded synthetic request record")
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(stream, body); err != nil {
		return nil, err
	}
	if body[0] != 0xa5 {
		return nil, errors.New("invalid synthetic record prefix")
	}
	return ber.ReadPacket(bytes.NewReader(body[1:]))
}

func (peer *capabilityPeer) reply(request *ber.Packet) ([]byte, error) {
	id, ok := request.Children[0].Value.(int64)
	if !ok {
		return nil, errors.New("expected integer synthetic search message ID")
	}
	query := request.Children[1]
	filter, err := ldap.DecompileFilter(query.Children[6])
	if err != nil {
		return nil, err
	}
	peer.mu.Lock()
	block := peer.blocks[filter]
	peer.mu.Unlock()
	if block != nil {
		block.once.Do(func() { close(block.entered) })
		select {
		case <-block.release:
		case <-peer.stop:
			return nil, nil
		}
	}
	if query.Children[0].Data.String() == "" {
		return append(capabilityEntry(id, "", map[string][]byte{
			"defaultNamingContext": []byte(capabilityBase), "dnsHostName": []byte(peer.host),
			"dsServiceName": []byte(peer.settingsDN()), "highestCommittedUSN": []byte("12345"),
		}),
			capabilityResult(id, ldap.ApplicationSearchResultDone, 0, "", nil)...), nil
	}
	if query.Children[0].Data.String() == peer.settingsDN() && query.Children[1].Value == int64(ldap.ScopeBaseObject) {
		return append(capabilityEntry(id, peer.settingsDN(), map[string][]byte{"invocationId": peer.invocationID()}),
			capabilityResult(id, ldap.ApplicationSearchResultDone, 0, "", nil)...), nil
	}
	if len(request.Children) != 3 {
		return nil, errors.New("paged collection missing controls")
	}
	var page *ldap.ControlPaging
	for _, packet := range request.Children[2].Children {
		control, err := ldap.DecodeControl(packet)
		if err != nil {
			return nil, err
		}
		if candidate, ok := control.(*ldap.ControlPaging); ok {
			page = candidate
		} else if control.GetControlType() == "1.2.840.113556.1.4.417" {
			peer.controls.Add(1)
		} else {
			return nil, errors.New("unexpected synthetic request control")
		}
	}
	if page == nil || page.PagingSize < 1 || page.PagingSize > 600 {
		return nil, errors.New("collection page outside fixture bounds")
	}
	offset := 0
	if len(page.Cookie) != 0 {
		var err error
		offset, err = strconv.Atoi(string(page.Cookie))
		if err != nil || offset < 0 || offset >= capabilityEntries {
			return nil, errors.New("invalid synthetic page cookie")
		}
	}
	end := min(offset+int(page.PagingSize), capabilityEntries)
	var body []byte
	for index := offset; index < end; index++ {
		value := []byte{0, 0xff, byte(index >> 8), byte(index)}
		body = append(body, capabilityEntry(id, fmt.Sprintf("CN=%s-%d,%s", peer.host, index, capabilityBase),
			map[string][]byte{"objectGUID;binary": value})...)
	}
	receipt := ldap.NewControlPaging(0)
	if end != capabilityEntries {
		receipt.SetCookie([]byte(strconv.Itoa(end)))
	}
	return append(body, capabilityResult(id, ldap.ApplicationSearchResultDone, 0, "", receipt)...), nil
}

func (peer *capabilityPeer) settingsDN() string {
	return "CN=NTDS Settings,CN=" + peer.host + ",CN=Configuration," + capabilityBase
}

func (peer *capabilityPeer) invocationID() []byte {
	return append([]byte{0, 0xff}, bytes.Repeat([]byte(peer.host[3:4]), 14)...)
}
