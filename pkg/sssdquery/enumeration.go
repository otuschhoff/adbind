package sssdquery

import (
	"context"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func isEnumeration(command string) bool {
	switch command {
	case cmdSetPWEnt, cmdGetPWEnt, cmdEndPWEnt, cmdSetGREnt, cmdGetGREnt, cmdEndGREnt:
		return true
	default:
		return false
	}
}

func snapshotFailed(command string, err error) bool {
	if err == nil {
		return false
	}
	if command == cmdSetNetGREnt {
		return identityquery.CodeOf(err) != identityquery.NotFound
	}
	if _, known := databaseKind(command); known {
		return identityquery.CodeOf(err) != identityquery.NotFound && identityquery.CodeOf(err) != identityquery.EnumerationEnd
	}
	return isEnumeration(command) && identityquery.CodeOf(err) != identityquery.EnumerationEnd
}

func (r *Responder) enumerate(ctx context.Context, query lookup, session *identityquery.EnumerationSession) ([]byte, error) {
	if !r.enumeration {
		return nil, queryError(identityquery.Unsupported, "SSSD enumeration is disabled")
	}
	if session == nil {
		return nil, queryError(identityquery.Unsupported, "enumeration requires a connection session")
	}
	users := strings.HasSuffix(query.command, "PWENT")
	if strings.HasPrefix(query.command, "END") {
		session.End(users)
		return nil, nil
	}
	if strings.HasPrefix(query.command, "GET") && query.id == 0 {
		return nil, queryError(identityquery.InvalidRequest, "zero enumeration page size")
	}
	var body []byte
	called := false
	err := r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		called = true
		if service == nil {
			return queryError(identityquery.Unavailable, "identity query service is not ready")
		}
		recordEncoder := enumerationEncoder(service, users)
		if strings.HasPrefix(query.command, "SET") {
			return session.Reset(ctx, service, recordEncoder)
		}
		records, err := session.Next(ctx, service, recordEncoder, query.id, maxBodySize-sssdEmptyCountBytes)
		if err != nil {
			return fmt.Errorf("read SSSD enumeration batch: %w", err)
		}
		var encodeErr error
		body, encodeErr = encodeRecordPage(records)
		return encodeErr
	})
	if err == nil && !called {
		err = queryError(identityquery.Unavailable, "enumeration generation borrow did not execute")
	}
	if canceled := ctx.Err(); canceled != nil {
		err = fmt.Errorf("SSSD enumeration query canceled: %w", canceled)
	}
	if err != nil && identityquery.CodeOf(err) != identityquery.EnumerationEnd {
		session.Fail(users)
	}
	return body, err
}

// encodeRecordPage preallocates the exact SSSD enumeration page reply buffer
// (8-byte count+reserved header followed by concatenated record payloads).
func encodeRecordPage(records []identityquery.EnumerationRecord) ([]byte, error) {
	totalBytes := sssdEmptyCountBytes
	for _, record := range records {
		totalBytes += len(record.Data)
	}
	packet := encoder{body: make([]byte, 0, totalBytes)}
	packet.count(len(records))
	packet.word(0)
	for _, record := range records {
		packet.append(record.Data)
	}
	return packet.body, packet.err
}

func enumerationEncoder(service *identityquery.Service, users bool) identityquery.EnumerationEncoder {
	if users {
		return identityquery.EnumerationEncoder{
			User: func(_ context.Context, user *ldapattr.UserInfo) (identityquery.EnumerationRecord, error) {
				var e encoder
				appendUser(&e, user)
				return identityquery.EnumerationRecord{Data: e.body}, e.err
			},
		}
	}
	return identityquery.EnumerationEncoder{
		Group: func(ctx context.Context, group *ldapattr.GroupInfo) (identityquery.EnumerationRecord, error) {
			var e encoder
			err := appendGroup(ctx, service, &e, group)
			return identityquery.EnumerationRecord{Data: e.body}, err
		},
	}
}
