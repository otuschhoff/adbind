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
	called := false
	err := r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		called = true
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
		data, extra, err = appendNativeEnumerationPage(command, users, records)
		return err
	})
	if err == nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = fmt.Errorf("winbind enumeration canceled: %w", ctxErr)
		} else if !called {
			err = queryError(identityquery.Unavailable, "identity query service is not ready")
		}
	}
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

func appendNativeEnumerationPage(command string, users bool, records []identityquery.EnumerationRecord) ([]byte, []byte, error) {
	recordCount := len(records)
	if recordCount > identityquery.EnumerationMaxRecords {
		return nil, nil, queryError(identityquery.TooLarge, "native enumeration exceeds record budget")
	}
	data := make([]byte, winbindWordBytes)
	binary.LittleEndian.PutUint32(data, uint32(recordCount))

	totalRows := 0
	totalMembers := 0
	for _, record := range records {
		totalRows += len(record.Data)
		if !users {
			if command == protocol.CmdNameGetGRLst {
				totalMembers++
			} else {
				totalMembers += len(record.Extra)
			}
		}
	}
	extra := make([]byte, 0, totalRows+totalMembers)
	if users {
		for _, record := range records {
			extra = append(extra, record.Data...)
		}
		return data, extra, nil
	}

	members := make([]byte, 0, totalMembers)
	for _, record := range records {
		if len(record.Data) < winbindGRRecordSize {
			return nil, nil, queryError(identityquery.InvalidMapping, "truncated native group enumeration record")
		}
		offset := len(members)
		if offset > protocol.NativeWinbindMaxExtra {
			return nil, nil, queryError(identityquery.TooLarge, "native enumeration exceeds member payload budget")
		}
		rowStart := len(extra)
		extra = append(extra, record.Data...)
		binary.LittleEndian.PutUint32(extra[rowStart+winbindGRMemOffset:], uint32(offset))
		if command == protocol.CmdNameGetGRLst {
			binary.LittleEndian.PutUint32(extra[rowStart+winbindGRNumMembersOffset:], 0)
			members = append(members, 0)
		} else {
			members = append(members, record.Extra...)
		}
	}
	return data, append(extra, members...), nil
}
