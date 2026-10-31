package directory

import (
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/ad/ldapclient"
)

var ErrInvalidMail = fmt.Errorf("%w: not a single supported bare mailbox", ErrMalformed)

// CanonicalMail selects exactly one uppercase SMTP: proxy address, falling
// back to one mail value only when there is no primary. Lowercase smtp: aliases
// are never selected. Other address types are not interpreted. Duplicate
// primary/mail values, malformed SMTP aliases and mixed-case SMTP prefixes
// fail explicitly. A different valid mail value does not override a primary.
// Output preserves stored spelling; this does not authorize delivery/relaying.
func CanonicalMail(entry *ldapclient.Entry) (string, error) {
	proxies, err := attributeValues(entry, "proxyAddresses")
	if err != nil {
		return "", err
	}
	var primary string
	for _, proxy := range proxies {
		if proxy == "" || !utf8.ValidString(proxy) || strings.ContainsAny(proxy, "\x00\r\n") {
			return "", ErrInvalidMail
		}
		if len(proxy) < 5 || !strings.EqualFold(proxy[:5], "smtp:") {
			continue
		}
		if proxy[:5] != "SMTP:" && proxy[:5] != "smtp:" {
			return "", ErrInvalidMail
		}
		address := proxy[5:]
		if err := bareMailbox(address); err != nil {
			return "", err
		}
		if proxy[:5] == "SMTP:" {
			if primary != "" {
				return "", ErrAmbiguousAttribute
			}
			primary = address
		}
	}
	fallback, err := SingleValue(entry, "mail")
	if err != nil && !errors.Is(err, ErrMissingAttribute) {
		return "", err
	}
	if err == nil {
		if err := bareMailbox(fallback); err != nil {
			return "", err
		}
	}
	if primary != "" {
		return primary, nil
	}
	if err != nil {
		return "", err
	}
	return fallback, nil
}

func bareMailbox(value string) error {
	if value == "" || len(value) > 254 || strings.ContainsAny(value, "\r\n\x00") || strings.Count(value, "@") != 1 {
		return ErrInvalidMail
	}
	for _, character := range value {
		if character < '!' || character > '~' {
			return ErrInvalidMail
		}
	}
	address, err := mail.ParseAddress(value)
	if err != nil || address.Name != "" || address.Address != value {
		return ErrInvalidMail
	}
	return nil
}
