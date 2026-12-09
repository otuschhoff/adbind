package winbindquery

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/wins"
)

func winsFailure(err error) error {
	code := identityquery.Unavailable
	switch {
	case errors.Is(err, wins.ErrInvalid):
		code = identityquery.InvalidRequest
	case errors.Is(err, wins.ErrNotFound):
		code = identityquery.NotFound
	case errors.Is(err, wins.ErrDenied):
		code = identityquery.Denied
	case errors.Is(err, wins.ErrTooLarge):
		code = identityquery.TooLarge
	case errors.Is(err, wins.ErrMalformed):
		code = identityquery.InvalidMapping
	case errors.Is(err, context.Canceled):
		code = identityquery.Cancelled
	case errors.Is(err, context.DeadlineExceeded):
		code = identityquery.Deadline
	}
	return &identityquery.Error{Code: code, Cause: err}
}

func (r *Responder) winsQuery(ctx context.Context, command string, request *protocol.NativeWinbindRequest) ([]byte, []byte, error) {
	if r.wins == nil {
		return nil, nil, queryError(identityquery.Unsupported, "explicit NetBIOS provider is disabled")
	}
	if len(request.Extra) != 0 || request.Domain != "" {
		return nil, nil, queryError(identityquery.InvalidRequest, "NetBIOS queries do not accept domain or extra-data selectors")
	}
	input, err := protocol.NativeWinbindString(request.Data[:fstringSize])
	if err != nil {
		return nil, nil, queryError(identityquery.InvalidRequest, "NetBIOS query requires terminated native text")
	}
	var text string
	if command == protocol.CmdNameWINSByName {
		text, err = r.winsByName(ctx, input)
	} else {
		text, err = r.winsByAddress(ctx, input)
	}
	if err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("winbind WINS request canceled: %w", err)
	}
	if len(text) >= fstringSize {
		return nil, nil, queryError(identityquery.TooLarge, "complete NetBIOS result exceeds native string capacity")
	}
	data := make([]byte, fstringSize)
	copy(data, text)
	return data, nil, nil
}

func (r *Responder) winsByName(ctx context.Context, input string) (string, error) {
	if err := wins.ValidateName(input); err != nil {
		return "", winsFailure(err)
	}
	addresses, err := r.wins.LookupName(ctx, input)
	if err != nil {
		return "", winsFailure(err)
	}
	if len(addresses) == 0 {
		return "", queryError(identityquery.InvalidMapping, "successful NetBIOS provider returned no addresses")
	}
	if len(addresses) > wins.MaxAddresses {
		return "", queryError(identityquery.TooLarge, "NetBIOS provider returned too many addresses")
	}
	values := make([]string, 0, len(addresses))
	seen := make(map[netip.Addr]bool)
	for _, address := range addresses {
		if wins.ValidateAddress(address) != nil || seen[address] {
			return "", queryError(identityquery.InvalidMapping, "invalid or duplicate NetBIOS address")
		}
		seen[address] = true
		values = append(values, address.String())
	}
	return strings.Join(values, " ") + "\t" + input + "\n", nil
}

func (r *Responder) winsByAddress(ctx context.Context, input string) (string, error) {
	address, err := netip.ParseAddr(input)
	if err != nil || wins.ValidateAddress(address) != nil {
		return "", queryError(identityquery.InvalidRequest, "reverse NetBIOS query requires unicast IPv4")
	}
	names, err := r.wins.LookupAddress(ctx, address)
	if err != nil {
		return "", winsFailure(err)
	}
	if len(names) > wins.MaxNames {
		return "", queryError(identityquery.TooLarge, "NetBIOS provider returned too many names")
	}
	for _, name := range names {
		if wins.ValidateName(name) != nil {
			return "", queryError(identityquery.InvalidMapping, "invalid NetBIOS node-status name")
		}
	}
	if len(names) == 0 {
		return input + "\n", nil
	}
	return input + "\t" + strings.Join(names, " ") + "\n", nil
}
