package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/dns"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--qualify" {
		report, err := runDNSQualification()
		if err == nil {
			err = json.NewEncoder(os.Stdout).Encode(report)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: ad-dns-consumer [--qualify]")
		os.Exit(2)
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("independent AD-aware cache-free DNS consumer passed")
}

func run() (err error) {
	fixture, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	var data atomic.Uint32
	var packets atomic.Uint32
	go func() {
		done <- serve(fixture, &data, &packets)
	}()
	defer func() { err = errors.Join(err, fixture.Close(), <-done) }()
	bootstrap := fixture.LocalAddr().(*net.UDPAddr).AddrPort()
	candidate := netip.MustParseAddrPort("192.0.2.53:53")
	client, err := addns.New(addns.Options{
		Domain: "ad.example", RecursionProbeZone: "recursion.example",
		Bootstrap: []netip.AddrPort{bootstrap},
		DNS: dns.Options{DialContext: func(ctx context.Context, transport, server string) (net.Conn, error) {
			if transport != "udp" {
				return nil, errors.New("unexpected consumer transport")
			}
			if server != bootstrap.String() && server != candidate.String() {
				return nil, errors.New("unexpected consumer endpoint")
			}
			return (&net.Dialer{}).DialContext(ctx, transport, bootstrap.String())
		}},
	})
	if err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		err = errors.Join(err, client.Close(cleanup))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	first, err := client.Query(ctx, "mail.example", dnsmessage.TypeA)
	if err != nil {
		return err
	}
	second, err := client.Query(ctx, "mail.example", dnsmessage.TypeA)
	if err != nil {
		return err
	}
	if first.Message.Answers[0].Body.(*dnsmessage.AResource).A == second.Message.Answers[0].Body.(*dnsmessage.AResource).A {
		return errors.New("warm query reused an answer")
	}
	host, err := client.LookupHost(ctx, "mail.example")
	if err != nil {
		return err
	}
	if len(host.Addresses) != 1 || len(host.Answers) != 2 || host.Answers[0].Server != candidate {
		return errors.New("host did not preserve complete qualified AD endpoint evidence")
	}
	if packets.Load() != 10 || data.Load() != 3 || client.Snapshot().Topology.LastProbes != 1 {
		return fmt.Errorf("unexpected cold/warm work: packets=%d answers=%d snapshot=%+v", packets.Load(), data.Load(), client.Snapshot())
	}
	return nil
}

func serve(conn *net.UDPConn, data, packets *atomic.Uint32) error {
	buffer := make([]byte, 65535)
	name := func(value string) dnsmessage.Name { return dnsmessage.MustNewName(value) }
	for {
		length, peer, err := conn.ReadFromUDPAddrPort(buffer)
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			return err
		}
		var request dnsmessage.Message
		if err := request.Unpack(buffer[:length]); err != nil {
			return err
		}
		packets.Add(1)
		question := request.Questions[0]
		text := question.Name.String()
		message := dnsmessage.Message{Header: dnsmessage.Header{ID: request.ID, Response: true, RecursionAvailable: true}, Questions: request.Questions}
		header := dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET, TTL: 60}
		soa := func(zone string) dnsmessage.Resource {
			return dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: name(zone), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.SOAResource{NS: name("ns." + zone), MBox: name("hostmaster." + zone), MinTTL: 60},
			}
		}
		switch {
		case question.Type == dnsmessage.TypeNS && text == "ad.example.":
			message.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.NSResource{NS: name("dc.ad.example.")}}}
		case question.Type == dnsmessage.TypeSRV && text == "_ldap._tcp.dc._msdcs.ad.example.":
			message.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.SRVResource{Target: name("dc.ad.example."), Port: 389}}}
		case question.Type == dnsmessage.TypeA && text == "dc.ad.example.":
			message.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 53}}}}
		case question.Type == dnsmessage.TypeSOA && text == "ad.example.":
			message.Authoritative = true
			message.Answers = []dnsmessage.Resource{soa("ad.example.")}
		case question.Type == dnsmessage.TypeA && strings.HasSuffix(text, ".recursion.example."):
			message.RCode = dnsmessage.RCodeNameError
			message.Authorities = []dnsmessage.Resource{soa("recursion.example.")}
		case question.Type == dnsmessage.TypeA && text == "mail.example.":
			message.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: [4]byte{198, 51, 100, byte(data.Add(1))}}}}
		case question.Type == dnsmessage.TypeAAAA && text == "dc.ad.example.":
			message.Authorities = []dnsmessage.Resource{soa("ad.example.")}
		case question.Type == dnsmessage.TypeAAAA && text == "mail.example.":
			message.Authorities = []dnsmessage.Resource{soa("example.")}
		default:
			return fmt.Errorf("unexpected private DNS question: %s/%d", text, question.Type)
		}
		packet, err := message.Pack()
		if err != nil {
			return err
		}
		if _, err := conn.WriteToUDPAddrPort(packet, peer); err != nil {
			return err
		}
	}
}
