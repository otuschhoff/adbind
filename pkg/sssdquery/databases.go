package sssdquery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/nssdb"
)

// Frozen SSSD uses Linux AF_INET/AF_INET6 even for a 32-bit NSS caller.
const (
	inetFamily                 = 2
	inet6Family                = 10
	ipv4ByteLen                = 4
	ipv6ByteLen                = 16
	servicePortMinRequestBytes = 9
	servicePortHeaderBytes     = 8
	servicePortPaddingBytes    = 6
)

func databaseKind(command string) (identityquery.DatabaseKind, bool) {
	switch command {
	case cmdGetServByName, cmdGetServByPort, cmdSetServEnt, cmdGetServEnt, cmdEndServEnt:
		return identityquery.ServicesDatabase, true
	case cmdGetHostByName2, cmdGetHostByAddr, cmdSetHostEnt, cmdGetHostEnt, cmdEndHostEnt:
		return identityquery.HostsDatabase, true
	case cmdGetNetByName, cmdGetNetByAddr, cmdSetNetEnt, cmdGetNetEnt, cmdEndNetEnt:
		return identityquery.NetworksDatabase, true
	default:
		return 0, false
	}
}

func (r *Responder) databaseEnabled(kind identityquery.DatabaseKind) bool {
	switch kind {
	case identityquery.ServicesDatabase:
		return r.services
	case identityquery.HostsDatabase:
		return r.hosts
	case identityquery.NetworksDatabase:
		return r.networks
	default:
		return false
	}
}

func isDatabaseEnumeration(command string) bool {
	_, known := databaseKind(command)
	return known && (strings.HasPrefix(command, "SET") || strings.HasPrefix(command, "END") || strings.HasPrefix(command, "GET") && strings.HasSuffix(command, "ENT"))
}

func parseTerminated(body []byte) (string, []byte, error) {
	end := bytes.IndexByte(body, 0)
	if end < 0 || end > maxNameSize {
		return "", nil, queryError(identityquery.InvalidRequest, "database name/protocol must be bounded and terminated")
	}
	raw := body[:end]
	for _, c := range raw {
		if c <= ' ' || c >= 127 {
			return "", nil, queryError(identityquery.InvalidRequest, "invalid database name/protocol text")
		}
	}
	return string(raw), body[end+1:], nil
}

func (r *Responder) parseDatabase(command string, body []byte) (lookup, error) {
	kind, _ := databaseKind(command)
	query := lookup{command: command}
	if !r.databaseEnabled(kind) {
		return query, queryError(identityquery.Unsupported, "SSSD database provider disabled")
	}
	if isDatabaseEnumeration(command) {
		return parseDatabaseEnumeration(query, body)
	}
	switch command {
	case cmdGetServByName, cmdGetServByPort:
		return parseServiceSelector(query, body)
	case cmdGetHostByName2, cmdGetNetByName:
		name, rest, err := parseTerminated(body)
		if err != nil || name == "" || len(rest) != 0 {
			return query, queryError(identityquery.InvalidRequest, "invalid database name")
		}
		query.name = name
	case cmdGetHostByAddr, cmdGetNetByAddr:
		address, err := parseDatabaseAddress(command, body)
		query.address = address
		return query, err
	}
	return query, nil
}

func parseServiceSelector(query lookup, body []byte) (lookup, error) {
	if query.command == cmdGetServByName {
		name, rest, err := parseTerminated(body)
		if err != nil || name == "" {
			return query, queryError(identityquery.InvalidRequest, "invalid service name")
		}
		proto, err := parseServiceProtocol(rest)
		if err != nil {
			return query, err
		}
		query.name, query.protocol = name, proto
		return query, nil
	}
	var zeroPad [servicePortPaddingBytes]byte
	if len(body) < servicePortMinRequestBytes || !bytes.Equal(body[2:servicePortHeaderBytes], zeroPad[:]) {
		return query, queryError(identityquery.InvalidRequest, "invalid service port request")
	}
	proto, err := parseServiceProtocol(body[servicePortHeaderBytes:])
	if err != nil {
		return query, err
	}
	query.port, query.protocol = binary.BigEndian.Uint16(body[:2]), proto
	return query, nil
}

func parseServiceProtocol(body []byte) (string, error) {
	proto, rest, err := parseTerminated(body)
	if err != nil || len(rest) != 0 || proto != "" && !nssdb.ValidName(proto) {
		return "", queryError(identityquery.InvalidRequest, "invalid service protocol")
	}
	return proto, nil
}

func parseDatabaseEnumeration(query lookup, body []byte) (lookup, error) {
	if !strings.HasPrefix(query.command, "GET") {
		if len(body) != 0 {
			return query, queryError(identityquery.InvalidRequest, "unexpected database enumeration control data")
		}
		return query, nil
	}
	if len(body) != sssdUint32Bytes || binary.LittleEndian.Uint32(body) == 0 {
		return query, queryError(identityquery.InvalidRequest, "invalid database enumeration page count")
	}
	query.id = binary.LittleEndian.Uint32(body)
	return query, nil
}

func parseDatabaseAddress(command string, body []byte) (netip.Addr, error) {
	if len(body) < sssdEmptyCountBytes {
		return netip.Addr{}, queryError(identityquery.InvalidRequest, "short database address")
	}
	family, length := binary.LittleEndian.Uint32(body), binary.LittleEndian.Uint32(body[sssdUint32Bytes:])
	if family != inetFamily && family != inet6Family || family == inetFamily && length != ipv4ByteLen || family == inet6Family && length != ipv6ByteLen ||
		command == cmdGetNetByAddr && family != inetFamily || int64(len(body)-sssdEmptyCountBytes) != int64(length) {
		return netip.Addr{}, queryError(identityquery.InvalidRequest, "invalid address family or length")
	}
	address, ok := netip.AddrFromSlice(body[sssdEmptyCountBytes:])
	if !ok {
		return netip.Addr{}, queryError(identityquery.InvalidRequest, "invalid database address bytes")
	}
	return address, nil
}

func appendService(record nssdb.Service) ([]byte, error) {
	var e encoder
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], record.Port)
	e.word(uint32(binary.LittleEndian.Uint16(port[:])))
	e.count(len(record.Aliases))
	e.text(record.Name)
	e.text(record.Protocol)
	for _, alias := range record.Aliases {
		e.text(alias)
	}
	return e.body, e.err
}

func appendHost(record nssdb.Host) ([]byte, error) {
	var e encoder
	e.count(len(record.Aliases))
	e.count(len(record.Addresses))
	e.text(record.Name)
	for _, alias := range record.Aliases {
		e.text(alias)
	}
	for _, address := range record.Addresses {
		e.text(address.String())
	}
	return e.body, e.err
}

func appendNetwork(record nssdb.Network) ([]byte, error) {
	var e encoder
	e.count(len(record.Aliases))
	e.text(record.Name)
	e.text(record.Address.String())
	for _, alias := range record.Aliases {
		e.text(alias)
	}
	return e.body, e.err
}

func (r *Responder) database(ctx context.Context, query lookup, session *identityquery.EnumerationSession) ([]byte, error) {
	kind, _ := databaseKind(query.command)
	if !r.databaseEnabled(kind) {
		return nil, queryError(identityquery.Unsupported, "database provider disabled")
	}
	if !isDatabaseEnumeration(query.command) {
		return r.databaseLookup(ctx, query)
	}
	if session == nil {
		return nil, queryError(identityquery.Unsupported, "database enumeration requires connection state")
	}
	if strings.HasPrefix(query.command, "END") {
		if err := session.EndDatabase(kind); err != nil {
			return nil, fmt.Errorf("end SSSD database enumeration: %w", err)
		}
		return nil, nil
	}
	return r.databasePage(ctx, query, session, kind)
}

func (r *Responder) databaseLookup(ctx context.Context, query lookup) ([]byte, error) {
	var body []byte
	called := false
	err := r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		called = true
		if service == nil {
			return queryError(identityquery.Unavailable, "database service unavailable")
		}
		data, lookupErr := databaseLookupReply(ctx, service, query)
		if data != nil {
			body = data
		}
		return lookupErr
	})
	if err == nil && !called {
		err = queryError(identityquery.Unavailable, "database generation borrow did not execute")
	}
	if canceled := ctx.Err(); canceled != nil {
		return body, fmt.Errorf("SSSD database query canceled: %w", canceled)
	}
	return body, err
}

func (r *Responder) databasePage(ctx context.Context, query lookup, session *identityquery.EnumerationSession, kind identityquery.DatabaseKind) ([]byte, error) {
	recordEncoder := identityquery.DatabaseEncoder{Service: appendService, Host: appendHost, Network: appendNetwork}
	var body []byte
	called := false
	borrowErr := r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		called = true
		if service == nil {
			return queryError(identityquery.Unavailable, "database service unavailable")
		}
		if strings.HasPrefix(query.command, "SET") {
			return session.ResetDatabase(ctx, service, kind, recordEncoder)
		}
		records, err := session.NextDatabase(ctx, service, kind, recordEncoder, query.id, maxBodySize-sssdEmptyCountBytes)
		if err != nil {
			return fmt.Errorf("read NSS database enumeration page: %w", err)
		}
		var encodeErr error
		body, encodeErr = encodeRecordPage(records)
		return encodeErr
	})
	if borrowErr == nil && !called {
		borrowErr = queryError(identityquery.Unavailable, "database enumeration generation borrow did not execute")
	}
	if canceled := ctx.Err(); canceled != nil {
		borrowErr = fmt.Errorf("SSSD database enumeration canceled: %w", canceled)
	}
	if borrowErr != nil && identityquery.CodeOf(borrowErr) != identityquery.EnumerationEnd {
		borrowErr = errors.Join(borrowErr, session.FailDatabase(kind))
	}
	return body, borrowErr
}

func databaseLookupReply(ctx context.Context, service *identityquery.Service, query lookup) ([]byte, error) {
	record, err := lookupDatabaseRecord(ctx, service, query)
	if err != nil {
		return nil, err
	}
	packet := encoder{body: make([]byte, 0, sssdEmptyCountBytes+len(record))}
	packet.word(1)
	packet.word(0)
	packet.append(record)
	return packet.body, packet.err
}

func lookupDatabaseRecord(ctx context.Context, service *identityquery.Service, query lookup) ([]byte, error) {
	switch query.command {
	case cmdGetServByName:
		entry, lookupErr := service.ServiceByName(ctx, query.name, query.protocol)
		if lookupErr != nil {
			return nil, fmt.Errorf("look up NSS service by name: %w", lookupErr)
		}
		return appendService(entry)
	case cmdGetServByPort:
		entry, lookupErr := service.ServiceByPort(ctx, query.port, query.protocol)
		if lookupErr != nil {
			return nil, fmt.Errorf("look up NSS service by port: %w", lookupErr)
		}
		return appendService(entry)
	case cmdGetHostByName2:
		entry, lookupErr := service.HostByName(ctx, query.name)
		if lookupErr != nil {
			return nil, fmt.Errorf("look up NSS host by name: %w", lookupErr)
		}
		return appendHost(entry)
	case cmdGetHostByAddr:
		entry, lookupErr := service.HostByAddress(ctx, query.address)
		if lookupErr != nil {
			return nil, fmt.Errorf("look up NSS host by address: %w", lookupErr)
		}
		return appendHost(entry)
	case cmdGetNetByName:
		entry, lookupErr := service.NetworkByName(ctx, query.name)
		if lookupErr != nil {
			return nil, fmt.Errorf("look up NSS network by name: %w", lookupErr)
		}
		return appendNetwork(entry)
	case cmdGetNetByAddr:
		entry, lookupErr := service.NetworkByAddress(ctx, query.address)
		if lookupErr != nil {
			return nil, fmt.Errorf("look up NSS network by address: %w", lookupErr)
		}
		return appendNetwork(entry)
	}
	return nil, nil
}
