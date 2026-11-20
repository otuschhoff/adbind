package nssdb

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestDatabaseModelsValidateAndDetach(t *testing.T) {
	services := []Service{{Name: "svc", Aliases: []string{"z", "a"}, Port: 443, Protocol: "TCP"}, {Name: "svc", Port: 443, Protocol: "udp"}}
	got, err := ValidateServices(services)
	if err != nil || got[0].Protocol != "tcp" || !reflect.DeepEqual(got[0].Aliases, []string{"a", "z"}) {
		t.Fatal(got, err)
	}
	got[0].Aliases[0] = "changed"
	if services[0].Aliases[1] != "a" {
		t.Fatal("aliases not detached")
	}
	hosts := []Host{{Name: "host", Aliases: []string{"alias"}, Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.1")}}}
	h, err := ValidateHosts(hosts)
	if err != nil || !h[0].Addresses[0].Is4() {
		t.Fatal(h, err)
	}
	h[0].Addresses[0] = netip.MustParseAddr("192.0.2.2")
	if hosts[0].Addresses[0].Is4() {
		t.Fatal("addresses not detached")
	}
	networks := []Network{{Name: "net", Address: netip.MustParseAddr("192.0.2.0")}}
	if _, err := ValidateNetworks(networks); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "bad name", "bad\x00name", "x/y", "é", strings.Repeat("x", MaxNameBytes+1)} {
		if ValidName(bad) {
			t.Fatal("unsafe name accepted", bad)
		}
	}
}

func TestDatabaseModelsRejectCollisionsAndCorruption(t *testing.T) {
	for _, records := range [][]Service{
		{{Name: "svc", Protocol: "tcp"}, {Name: "SVC", Protocol: "tcp", Port: 1}},
		{{Name: "svc", Protocol: "tcp", Port: 1}, {Name: "other", Protocol: "tcp", Port: 1}},
		{{Name: "svc", Protocol: "tcp", Aliases: []string{"SVC"}}},
		{{Name: "svc", Protocol: "bad/proto"}},
	} {
		if _, err := ValidateServices(records); !errors.Is(err, ErrInvalid) {
			t.Fatal("ambiguous/corrupt services accepted", records, err)
		}
	}
	ip := netip.MustParseAddr("192.0.2.1")
	for _, records := range [][]Host{
		{{Name: "h"}},
		{{Name: "h", Addresses: []netip.Addr{{}}}},
		{{Name: "h", Addresses: []netip.Addr{netip.MustParseAddr("fe80::1%eth0")}}},
		{{Name: "h", Addresses: []netip.Addr{ip, ip}}},
		{{Name: "h", Addresses: []netip.Addr{ip}}, {Name: "other", Addresses: []netip.Addr{ip}}},
		{{Name: "h", Aliases: []string{"alias"}, Addresses: []netip.Addr{ip}}, {Name: "ALIAS", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.2")}}},
	} {
		if _, err := ValidateHosts(records); !errors.Is(err, ErrInvalid) {
			t.Fatal("ambiguous/corrupt hosts accepted", records, err)
		}
	}
	for _, records := range [][]Network{
		{{Name: "net", Address: netip.MustParseAddr("2001:db8::")}},
		{{Name: "net", Address: ip}, {Name: "other", Address: ip}},
		{{Name: "net", Address: ip, Aliases: []string{"alias", "ALIAS"}}},
	} {
		if _, err := ValidateNetworks(records); !errors.Is(err, ErrInvalid) {
			t.Fatal(records, err)
		}
	}
}

func TestDatabaseCapacityAndDecimalNetworkSemantics(t *testing.T) {
	if _, err := ValidateServices(make([]Service, MaxRecords+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	if _, err := ValidateHosts(make([]Host, MaxRecords+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	if _, err := ValidateNetworks(make([]Network, MaxRecords+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	aliases := make([]string, 0, 600)
	size := len("svc") + 128 + len("tcp")
	for size+MaxNameBytes+32 <= MaxBytes {
		aliases = append(aliases, fmt.Sprintf("%04d", len(aliases))+strings.Repeat("x", MaxNameBytes-4))
		size += MaxNameBytes + 32
	}
	remaining := MaxBytes - size - 32
	if remaining > 0 {
		aliases = append(aliases, strings.Repeat("y", remaining))
	}
	if _, err := ValidateServices([]Service{{Name: "svc", Protocol: "tcp", Aliases: aliases}}); err != nil {
		t.Fatal("exact byte budget rejected", err)
	}
	aliases[len(aliases)-1] += "x"
	if _, err := ValidateServices([]Service{{Name: "svc", Protocol: "tcp", Aliases: aliases}}); !errors.Is(err, ErrTooLarge) {
		t.Fatal("one byte overflow accepted", err)
	}
	for text, want := range map[string]string{"127": "0.0.0.127", "192.168": "0.0.192.168", "192.168.1": "0.192.168.1", "192.0.2.0": "192.0.2.0", "0": "0.0.0.0"} {
		got, err := ParseNetwork(text)
		if err != nil || got.String() != want {
			t.Fatal(text, got, err)
		}
	}
	for _, text := range []string{"", "256", "1.2.3.4.5", "1..2", "01.2", "0x7f", "127/8", "2001:db8::", "-1", " 127", "1.+2", strings.Repeat(".", MaxBytes)} {
		if _, err := ParseNetwork(text); err == nil {
			t.Fatal("invalid network number accepted", text)
		}
	}
}

func FuzzNetworkNumber(f *testing.F) {
	for _, seed := range []string{"127", "192.168", "192.0.2.0", "0x7f", "::1", "1.2.3.4.5"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if address, err := ParseNetwork(value); err == nil {
			if !address.Is4() {
				t.Fatal("non-IPv4 network")
			}
			roundTrip, err := ParseNetwork(address.String())
			if err != nil || roundTrip != address {
				t.Fatal("network number changed on round trip", address, roundTrip, err)
			}
		}
	})
}
