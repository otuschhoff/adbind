package directory

import (
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"unicode/utf8"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

// ErrInvalidMail indicates malformed or unsupported mailbox data.
var ErrInvalidMail = fmt.Errorf("%w: not a single supported bare mailbox", ErrMalformed)

// CanonicalMail selects exactly one uppercase SMTP: proxy address, falling
// back to one mail value only when there is no primary. Lowercase smtp: aliases
// are never selected. Other address types are not interpreted. Duplicate
// primary/mail values, malformed SMTP aliases and mixed-case SMTP prefixes
// fail explicitly. A different valid mail value does not override a primary.
// Output preserves stored spelling; this does not authorize delivery/relaying.
func CanonicalMail(entry *adldap.Entry) (string, error) {
	proxies, err := attributeValues(entry, "proxyAddresses")
	if err != nil {
		return "", err
	}
	primary, err := primaryMailbox(proxies)
	if err != nil {
		return "", err
	}
	fallback, err := SingleValue(entry, "mail")
	if err == nil {
		if invalid := bareMailbox(fallback); invalid != nil {
			return "", invalid
		}
	}
	if primary != "" && (err == nil || errors.Is(err, ErrMissingAttribute)) {
		return primary, nil
	}
	return fallback, err
}

func primaryMailbox(proxies []string) (string, error) {
	var primary string
	for _, proxy := range proxies {
		address, err := primaryProxy(proxy)
		if err != nil {
			return "", err
		}
		if address == "" {
			continue
		}
		if primary != "" {
			return "", ErrAmbiguousAttribute
		}
		primary = address
	}
	return primary, nil
}

func primaryProxy(proxy string) (string, error) {
	if proxy == "" || !utf8.ValidString(proxy) || strings.ContainsAny(proxy, "\x00\r\n") {
		return "", ErrInvalidMail
	}
	if len(proxy) < 5 || !strings.EqualFold(proxy[:5], "smtp:") {
		return "", nil
	}
	prefix, address := proxy[:5], proxy[5:]
	if prefix != "SMTP:" && prefix != "smtp:" {
		return "", ErrInvalidMail
	}
	if err := bareMailbox(address); err != nil {
		return "", err
	}
	if prefix == "smtp:" {
		return "", nil
	}
	return address, nil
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
