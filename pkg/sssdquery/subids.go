package sssdquery

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/subidranges"
)

func validateSubIDProfile(profileID string, enabled bool) error {
	if enabled && profileID == "ubuntu2204-amd64" {
		return errors.New("frozen Ubuntu 22.04 packages have no native libsubid/SSSD subid client pair")
	}
	return nil
}

func (r *Responder) parseSubID(body []byte) (lookup, error) {
	if !r.subIDs {
		return lookup{}, queryError(identityquery.Unsupported, "SSSD subordinate ID provider is disabled")
	}
	if len(body) < 2 || len(body) > subidranges.MaxName+1 || body[len(body)-1] != 0 ||
		bytes.IndexByte(body[:len(body)-1], 0) >= 0 {
		return lookup{}, queryError(identityquery.InvalidRequest, "subordinate ID owner must be one bounded terminated UTF-8 name")
	}
	name := string(body[:len(body)-1])
	if !subidranges.ValidOwnerName(name) {
		return lookup{}, queryError(identityquery.InvalidRequest, "subordinate ID owner must be one bounded terminated UTF-8 name")
	}
	return lookup{command: cmdGetSubIDRanges, name: name}, nil
}

func (r *Responder) subID(ctx context.Context, name string) ([]byte, error) {
	const subIDReplyWords = 6
	var body []byte
	called := false
	err := r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		called = true
		if service == nil {
			return queryError(identityquery.Unavailable, "subordinate ID identity service unavailable")
		}
		record, err := service.SubIDRanges(ctx, name)
		if err != nil {
			return fmt.Errorf("resolve SSSD subordinate ID ranges: %w", err)
		}
		e := encoder{body: make([]byte, 0, subIDReplyWords*sssdUint32Bytes)}
		for _, word := range [subIDReplyWords]uint32{1, 1, record.UID.Start, record.UID.Count, record.GID.Start, record.GID.Count} {
			e.word(word)
		}
		if err := service.CheckCurrent(ctx); err != nil {
			return fmt.Errorf("check SSSD subordinate ID query generation: %w", err)
		}
		body = e.body
		return e.err
	})
	if err == nil && !called {
		err = queryError(identityquery.Unavailable, "subordinate ID generation borrow did not execute")
	}
	if canceled := ctx.Err(); canceled != nil {
		return body, fmt.Errorf("SSSD subordinate ID query canceled: %w", canceled)
	}
	return body, err
}
