package sssdquery

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/certmapping"
	"github.com/otuschhoff/adbind/pkg/identityquery"
)

const (
	maxCertificateText        = (certmapping.MaxDER + 2) / 3 * 4
	errExists          uint32 = 17
)

func (r *Responder) parseCertificate(command string, body []byte) (lookup, error) {
	if !r.certificates {
		return lookup{}, queryError(identityquery.Unsupported, "SSSD certificate provider is disabled")
	}
	if len(body) < 2 || len(body) > maxCertificateText+1 || body[len(body)-1] != 0 || bytes.IndexByte(body[:len(body)-1], 0) >= 0 {
		return lookup{}, queryError(identityquery.InvalidRequest, "certificate request requires one bounded terminated base64 string")
	}
	text := string(body[:len(body)-1])
	der, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || base64.StdEncoding.EncodeToString(der) != text {
		return lookup{}, queryError(identityquery.InvalidRequest, "certificate request is not canonical padded base64")
	}
	if err := certmapping.ValidateDER(der); err != nil {
		return lookup{}, queryError(identityquery.InvalidRequest, "certificate request is not one bounded DER certificate")
	}
	return lookup{command: command, name: string(der)}, nil
}

func (r *Responder) certificate(ctx context.Context, query lookup) ([]byte, error) {
	var body []byte
	called := false
	err := r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		called = true
		if service == nil {
			return queryError(identityquery.Unavailable, "certificate identity service unavailable")
		}
		accounts, err := service.CertificateUsers(ctx, []byte(query.name))
		if err != nil {
			return fmt.Errorf("resolve SSSD certificate users: %w", err)
		}
		accounts, err = certificateResponseAccounts(query.command, accounts)
		if err != nil {
			return err
		}
		var e encoder
		e.count(len(accounts))
		e.word(0)
		for _, account := range accounts {
			e.word(uint32(account.Kind))
			e.text(qualified(account.Name, account.Domain))
		}
		if err := service.CheckCurrent(ctx); err != nil {
			return fmt.Errorf("check SSSD certificate query generation: %w", err)
		}
		body = e.body
		return e.err
	})
	if err == nil && !called {
		err = queryError(identityquery.Unavailable, "certificate generation borrow did not execute")
	}
	if canceled := ctx.Err(); canceled != nil {
		return body, fmt.Errorf("SSSD certificate query canceled: %w", canceled)
	}
	return body, err
}

func certificateResponseAccounts(command string, accounts []identityquery.Account) ([]identityquery.Account, error) {
	if command != cmdGetNameByCert {
		return accounts, nil
	}
	if len(accounts) == 0 {
		return nil, queryError(identityquery.NotFound, "certificate matched no accounts")
	}
	first := accounts[0].Domain
	if len(accounts) > 1 && accounts[1].Domain == first {
		return nil, queryError(identityquery.Ambiguous, "certificate matches multiple users in the selected domain")
	}
	return accounts[:1], nil
}
