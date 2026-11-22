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
	inetFamily  = 2
	inet6Family = 10
)

func databaseKind(command string) (identityquery.DatabaseKind, bool) {
	switch command {
	case "GETSERVBYNAME", "GETSERVBYPORT", "SETSERVENT", "GETSERVENT", "ENDSERVENT":
		return identityquery.ServicesDatabase, true
	case "GETHOSTBYNAME2", "GETHOSTBYADDR", "SETHOSTENT", "GETHOSTENT", "ENDHOSTENT":
		return identityquery.HostsDatabase, true
	case "GETNETBYNAME", "GETNETBYADDR", "SETNETENT", "GETNETENT", "ENDNETENT":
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
	value := string(body[:end])
	for _, c := range []byte(value) {
		if c <= ' ' || c >= 127 {
			return "", nil, queryError(identityquery.InvalidRequest, "invalid database name/protocol text")
		}
	}
	return value, body[end+1:], nil
}

func (r *Responder) parseDatabase(command string, body []byte) (lookup, error) {
	kind, _ := databaseKind(command)
	query := lookup{command: command}
	if !r.databaseEnabled(kind) {
		return query, queryError(identityquery.Unsupported, "SSSD database provider disabled")
	}
	if isDatabaseEnumeration(command) {
		if strings.HasPrefix(command, "GET") {
			if len(body) != 4 || binary.LittleEndian.Uint32(body) == 0 {
				return query, queryError(identityquery.InvalidRequest, "invalid database enumeration page count")
			}
			query.id = binary.LittleEndian.Uint32(body)
		} else if len(body) != 0 {
			return query, queryError(identityquery.InvalidRequest, "unexpected database enumeration control data")
		}
		return query, nil
	}
	switch command {
	case "GETSERVBYNAME":
		name, rest, err := parseTerminated(body)
		if err != nil || name == "" {
			return query, queryError(identityquery.InvalidRequest, "invalid service name")
		}
		proto, rest, err := parseTerminated(rest)
		if err != nil || len(rest) != 0 || proto != "" && !nssdb.ValidName(proto) {
			return query, queryError(identityquery.InvalidRequest, "invalid service protocol")
		}
		query.name, query.protocol = name, proto
	case "GETSERVBYPORT":
		if len(body) < 9 || !bytes.Equal(body[2:8], make([]byte, 6)) {
			return query, queryError(identityquery.InvalidRequest, "invalid service port request")
		}
		proto, rest, err := parseTerminated(body[8:])
		if err != nil || len(rest) != 0 || proto != "" && !nssdb.ValidName(proto) {
			return query, queryError(identityquery.InvalidRequest, "invalid service protocol")
		}
		query.id, query.protocol = uint32(binary.BigEndian.Uint16(body[:2])), proto
	case "GETHOSTBYNAME2", "GETNETBYNAME":
		name, rest, err := parseTerminated(body)
		if err != nil || name == "" || len(rest) != 0 {
			return query, queryError(identityquery.InvalidRequest, "invalid database name")
		}
		query.name = name
	case "GETHOSTBYADDR", "GETNETBYADDR":
		if len(body) < 8 {
			return query, queryError(identityquery.InvalidRequest, "short database address")
		}
		family, length := binary.LittleEndian.Uint32(body), binary.LittleEndian.Uint32(body[4:])
		if family != inetFamily && family != inet6Family || family == inetFamily && length != 4 || family == inet6Family && length != 16 ||
			command == "GETNETBYADDR" && family != inetFamily || int64(len(body)-8) != int64(length) {
			return query, queryError(identityquery.InvalidRequest, "invalid address family or length")
		}
		address, ok := netip.AddrFromSlice(body[8:])
		if !ok {
			return query, queryError(identityquery.InvalidRequest, "invalid database address bytes")
		}
		query.address = address
	}
	return query, nil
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
	recordEncoder := identityquery.DatabaseEncoder{Service: appendService, Host: appendHost, Network: appendNetwork}
	enumerating := isDatabaseEnumeration(query.command)
	if session == nil {
		if enumerating {
			return nil, queryError(identityquery.Unsupported, "database enumeration requires connection state")
		}
	} else if enumerating && strings.HasPrefix(query.command, "END") {
		if err := session.EndDatabase(kind); err != nil {
			return nil, fmt.Errorf("end SSSD database enumeration: %w", err)
		}
		return nil, nil
	}
	var body []byte
	err := r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		if service == nil {
			return queryError(identityquery.Unavailable, "database service unavailable")
		}
		if enumerating {
			if strings.HasPrefix(query.command, "SET") {
				return session.ResetDatabase(ctx, service, kind, recordEncoder)
			}
			records, err := session.NextDatabase(ctx, service, kind, recordEncoder, query.id, maxBodySize-8)
			if err != nil {
				return fmt.Errorf("read NSS database enumeration page: %w", err)
			}
			var packet encoder
			packet.count(len(records))
			packet.word(0)
			for _, record := range records {
				packet.append(record.Data)
			}
			body = packet.body
			return packet.err
		}
		var record []byte
		var err error
		switch query.command {
		case "GETSERVBYNAME":
			entry, lookupErr := service.ServiceByName(ctx, query.name, query.protocol)
			if lookupErr != nil {
				return fmt.Errorf("look up NSS service by name: %w", lookupErr)
			}
			record, err = appendService(entry)
		case "GETSERVBYPORT":
			entry, lookupErr := service.ServiceByPort(ctx, uint16(query.id), query.protocol)
			if lookupErr != nil {
				return fmt.Errorf("look up NSS service by port: %w", lookupErr)
			}
			record, err = appendService(entry)
		case "GETHOSTBYNAME2":
			entry, lookupErr := service.HostByName(ctx, query.name)
			if lookupErr != nil {
				return fmt.Errorf("look up NSS host by name: %w", lookupErr)
			}
			record, err = appendHost(entry)
		case "GETHOSTBYADDR":
			entry, lookupErr := service.HostByAddress(ctx, query.address)
			if lookupErr != nil {
				return fmt.Errorf("look up NSS host by address: %w", lookupErr)
			}
			record, err = appendHost(entry)
		case "GETNETBYNAME":
			entry, lookupErr := service.NetworkByName(ctx, query.name)
			if lookupErr != nil {
				return fmt.Errorf("look up NSS network by name: %w", lookupErr)
			}
			record, err = appendNetwork(entry)
		case "GETNETBYADDR":
			entry, lookupErr := service.NetworkByAddress(ctx, query.address)
			if lookupErr != nil {
				return fmt.Errorf("look up NSS network by address: %w", lookupErr)
			}
			record, err = appendNetwork(entry)
		}
		if err != nil {
			return err
		}
		var packet encoder
		packet.word(1)
		packet.word(0)
		packet.append(record)
		body = packet.body
		return packet.err
	})
	if err != nil && session != nil && isDatabaseEnumeration(query.command) && identityquery.CodeOf(err) != identityquery.EnumerationEnd {
		err = errors.Join(err, session.FailDatabase(kind))
	}
	return body, err
}
