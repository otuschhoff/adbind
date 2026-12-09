package winbindquery

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func (r *Responder) enumerate(ctx context.Context, command string, request *protocol.NativeWinbindRequest, session *identityquery.EnumerationSession) ([]byte, []byte, error) {
	if !r.enumeration {
		return nil, nil, queryError(identityquery.Unsupported, "native enumeration is disabled")
	}
	if session == nil {
		return nil, nil, queryError(identityquery.Unsupported, "enumeration requires a connection session")
	}
	users := strings.HasSuffix(command, "PWENT")
	if strings.HasPrefix(command, "END") {
		session.End(users)
		return nil, nil, nil
	}
	count := binary.LittleEndian.Uint32(request.Data)
	if strings.HasPrefix(command, "GET") && count == 0 {
		return nil, nil, queryError(identityquery.InvalidRequest, "zero enumeration page size")
	}
	var data, extra []byte
	err := r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		if service == nil {
			return queryError(identityquery.Unavailable, "identity query service is not ready")
		}
		encoder := nativeEnumerationEncoder(service, users)
		if strings.HasPrefix(command, "SET") {
			return session.Reset(ctx, service, encoder)
		}
		records, err := session.Next(ctx, service, encoder, count, protocol.NativeWinbindMaxExtra)
		if err != nil {
			return fmt.Errorf("read winbind enumeration batch: %w", err)
		}
		data, extra, err = appendNativeEnumerationPage(command, users, records, data, extra)
		return err
	})
	if err != nil && identityquery.CodeOf(err) != identityquery.EnumerationEnd {
		session.Fail(users)
	}
	return data, extra, err
}

func nativeEnumerationEncoder(service *identityquery.Service, users bool) identityquery.EnumerationEncoder {
	if users {
		return identityquery.EnumerationEncoder{
			User: func(ctx context.Context, user *ldapattr.UserInfo) (identityquery.EnumerationRecord, error) {
				return nativeUserRecord(ctx, service, user)
			},
		}
	}
	return identityquery.EnumerationEncoder{
		Group: func(ctx context.Context, group *ldapattr.GroupInfo) (identityquery.EnumerationRecord, error) {
			return nativeGroupRecord(ctx, service, group)
		},
	}
}

func appendNativeEnumerationPage(command string, users bool, records []identityquery.EnumerationRecord, data, extra []byte) ([]byte, []byte, error) {
	recordCount := len(records)
	if recordCount > identityquery.EnumerationMaxRecords {
		return data, extra, queryError(identityquery.TooLarge, "native enumeration exceeds record budget")
	}
	data = make([]byte, 4)
	binary.LittleEndian.PutUint32(data, uint32(recordCount))
	var members []byte
	for _, record := range records {
		row := append([]byte(nil), record.Data...)
		if users {
			extra = append(extra, row...)
			continue
		}
		offset := len(members)
		if offset > protocol.NativeWinbindMaxExtra {
			return data, extra, queryError(identityquery.TooLarge, "native enumeration exceeds member payload budget")
		}
		binary.LittleEndian.PutUint32(row[520:], uint32(offset))
		if command == protocol.CmdNameGetGRLst {
			binary.LittleEndian.PutUint32(row[516:], 0)
			members = append(members, 0)
		} else {
			members = append(members, record.Extra...)
		}
		extra = append(extra, row...)
	}
	return data, append(extra, members...), nil
}
