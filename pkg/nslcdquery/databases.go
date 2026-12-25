package nslcdquery

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"strings"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/nssdb"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

const (
	// POSIX / Linux AF_INET and AF_INET6 wire address families expected by nss-pam-ldapd.
	nslcdAFInet  uint32 = 2
	nslcdAFInet6 uint32 = 10

	// nss-pam-ldapd network responses encode a single network address per entry.
	nslcdNetworkAddressCount uint32 = 1
)

func databaseKind(command string) identityquery.DatabaseKind {
	if strings.HasPrefix(command, "HOST_") {
		return identityquery.HostsDatabase
	}
	if strings.HasPrefix(command, "NETWORK_") {
		return identityquery.NetworksDatabase
	}
	return identityquery.ServicesDatabase
}

func (e *encoder) address(address netip.Addr) {
	if e.err != nil {
		return
	}
	if !address.IsValid() {
		e.err = queryError(identityquery.InvalidMapping, "nslcd address record is invalid")
		return
	}
	family := nslcdAFInet6
	if address.Is4() {
		family = nslcdAFInet
	}
	e.word(family)
	raw := address.AsSlice()
	e.count(len(raw))
	e.append(raw)
}

func appendHost(record nssdb.Host) ([]byte, error) {
	var e encoder
	e.word(protocol.NSLCDResultBegin)
	e.text(record.Name)
	e.texts(record.Aliases)
	e.count(len(record.Addresses))
	for _, address := range record.Addresses {
		e.address(address)
	}
	return e.body, e.err
}

func appendNetwork(record nssdb.Network) ([]byte, error) {
	var e encoder
	e.word(protocol.NSLCDResultBegin)
	e.text(record.Name)
	e.texts(record.Aliases)
	e.word(nslcdNetworkAddressCount)
	e.address(record.Address)
	return e.body, e.err
}

func appendService(record nssdb.Service) ([]byte, error) {
	var e encoder
	e.word(protocol.NSLCDResultBegin)
	e.text(record.Name)
	e.texts(record.Aliases)
	e.word(uint32(record.Port))
	e.text(record.Protocol)
	return e.body, e.err
}

func database(ctx context.Context, service *identityquery.Service, command string, request *protocol.NSLCDRequest) ([]byte, error) {
	switch command {
	case "HOST_BYNAME":
		record, err := service.HostByName(ctx, request.Name)
		if err != nil {
			return nil, fmt.Errorf("look up host by name: %w", err)
		}
		return appendHost(record)
	case "HOST_BYADDR":
		record, err := service.HostByAddress(ctx, request.Address)
		if err != nil {
			return nil, fmt.Errorf("look up host by address: %w", err)
		}
		return appendHost(record)
	case "NETWORK_BYNAME":
		record, err := service.NetworkByName(ctx, request.Name)
		if err != nil {
			return nil, fmt.Errorf("look up network by name: %w", err)
		}
		return appendNetwork(record)
	case "NETWORK_BYADDR":
		record, err := service.NetworkByAddress(ctx, request.Address)
		if err != nil {
			return nil, fmt.Errorf("look up network by address: %w", err)
		}
		return appendNetwork(record)
	case "SERVICE_BYNAME":
		record, err := service.ServiceByName(ctx, request.Name, request.Protocol)
		if err != nil {
			return nil, fmt.Errorf("look up service by name: %w", err)
		}
		return appendService(record)
	case "SERVICE_BYNUMBER":
		port := request.ID
		if port > math.MaxUint16 {
			return nil, queryError(identityquery.InvalidRequest, "nslcd service port exceeds uint16")
		}
		record, err := service.ServiceByPort(ctx, uint16(port), request.Protocol)
		if err != nil {
			return nil, fmt.Errorf("look up service by port: %w", err)
		}
		return appendService(record)
	case "NETGROUP_BYNAME":
		return netgroupByName(ctx, service, request.Name)
	default:
		return nil, queryError(identityquery.Unsupported, "unsupported nslcd database query")
	}
}

func netgroupByName(ctx context.Context, service *identityquery.Service, name string) ([]byte, error) {
	triples, err := service.Netgroup(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("look up netgroup triples: %w", err)
	}
	var e encoder
	e.word(protocol.NSLCDResultBegin)
	e.text(name)
	for _, triple := range triples {
		e.word(protocol.NSLCDNetgroupTriple)
		e.text(triple.Host)
		e.text(triple.User)
		e.text(triple.Domain)
	}
	e.word(protocol.NSLCDNetgroupEnd)
	return e.body, e.err
}
