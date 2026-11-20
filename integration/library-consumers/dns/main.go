package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

func run() (err error) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	var packets atomic.Uint32
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, peer, err := server.ReadFrom(buffer)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					done <- nil
				} else {
					done <- err
				}
				return
			}
			var request dnsmessage.Message
			if err := request.Unpack(buffer[:n]); err != nil || len(request.Questions) != 1 {
				done <- fmt.Errorf("private DNS request: %v", err)
				return
			}
			count := packets.Add(1)
			query := request.Questions[0]
			response := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: request.ID, Response: true, Authoritative: true, RecursionAvailable: true},
				Questions: request.Questions,
			}
			if query.Type == dnsmessage.TypeA {
				response.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: query.Name, Type: query.Type, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, byte(count)}},
				}}
			} else {
				zone, _ := dnsmessage.NewName("example.test.")
				response.Authorities = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: zone, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.SOAResource{NS: zone, MBox: zone, MinTTL: 60},
				}}
			}
			packet, err := response.Pack()
			if err != nil {
				done <- err
				return
			}
			if _, err := server.WriteTo(packet, peer); err != nil {
				done <- err
				return
			}
		}
	}()
	defer func() {
		err = errors.Join(err, server.Close(), <-done)
	}()
	endpoint, err := netip.ParseAddrPort(server.LocalAddr().String())
	if err != nil {
		return err
	}
	client, err := dns.New(dns.Options{Servers: []netip.AddrPort{endpoint}})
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
	first, err := client.Query(ctx, "mail.example.test", dnsmessage.TypeA)
	if err != nil {
		return err
	}
	second, err := client.Query(ctx, "mail.example.test", dnsmessage.TypeA)
	if err != nil {
		return err
	}
	if first.Message.Answers[0].Body.(*dnsmessage.AResource).A == second.Message.Answers[0].Body.(*dnsmessage.AResource).A {
		return errors.New("query reused an answer")
	}
	host, err := client.LookupHost(ctx, "mail.example.test")
	if err != nil {
		return fmt.Errorf("complete fresh host lookup: %w", err)
	}
	if len(host.Addresses) != 1 || packets.Load() != 4 {
		return fmt.Errorf("complete fresh host lookup: packets=%d addresses=%d", packets.Load(), len(host.Addresses))
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("independent cache-free DNS consumer passed")
}
