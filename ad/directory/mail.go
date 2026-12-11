package directory

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"unicode/utf8"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

// ErrInvalidMail indicates malformed or unsupported mailbox data.
var ErrInvalidMail = fmt.Errorf("%w: not a single supported bare mailbox", ErrMalformed)

const (
	attrProxyAddresses  = "proxyAddresses"
	objectClassComputer = "computer"
)

// CanonicalMailbox holds the canonical SMTP address resolved for a directory
// account, or IsComputer == true when the principal is a mail-less computer
// account.
type CanonicalMailbox struct {
	Address    string
	IsComputer bool
}

// LookupCanonicalMailbox resolves principal in realm via finder (requesting
// mail, proxyAddresses, and objectClass) and returns its canonical mailbox.
// When the entry has no mailbox (ErrMissingAttribute) and carries objectClass
// "computer", it returns CanonicalMailbox{IsComputer: true}, nil.
func LookupCanonicalMailbox(ctx context.Context, finder UniqueFinder, principal, realm string) (CanonicalMailbox, error) {
	if finder == nil {
		return CanonicalMailbox{}, errors.New("directory finder is required")
	}
	selector, err := UserByPrincipal(principal, realm)
	if err != nil {
		return CanonicalMailbox{}, fmt.Errorf("build principal selector: %w", err)
	}
	entry, err := finder.FindUnique(ctx, selector, []string{attrMail, attrProxyAddresses, schema.AttrObjectClass})
	if err != nil {
		return CanonicalMailbox{}, fmt.Errorf("lookup principal mailbox: %w", err)
	}
	address, err := CanonicalMail(entry)
	if err == nil {
		return CanonicalMailbox{Address: address}, nil
	}
	if errors.Is(err, ErrMissingAttribute) {
		isComputer, classErr := HasObjectClass(entry, objectClassComputer)
		if classErr != nil {
			return CanonicalMailbox{}, errors.Join(err, classErr)
		}
		if isComputer {
			return CanonicalMailbox{IsComputer: true}, nil
		}
	}
	return CanonicalMailbox{}, err
}

// CanonicalMail selects exactly one uppercase SMTP: proxy address, falling
// back to one mail value only when there is no primary. Lowercase smtp: aliases
// are never selected. Other address types are not interpreted. Duplicate
// primary/mail values, malformed SMTP aliases and mixed-case SMTP prefixes
// fail explicitly. A different valid mail value does not override a primary.
// Output preserves stored spelling; this does not authorize delivery/relaying.
func CanonicalMail(entry *adldap.Entry) (string, error) {
	proxies, err := attributeValues(entry, attrProxyAddresses)
	if err != nil {
		return "", err
	}
	primary, err := primaryMailbox(proxies)
	if err != nil {
		return "", err
	}
	fallback, err := SingleValue(entry, attrMail)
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

const (
	maxMailboxBytes    = 254
	asciiSpace         = 0x20
	asciiTilde         = 0x7e
	bareAddrDisallowed = " \"<>@\\,()"
	minQuotedLocalLen  = 3
)

func bareMailbox(value string) error {
	if value == "" || len(value) > maxMailboxBytes || !isPrintableASCII(value) {
		return ErrInvalidMail
	}
	if hasDisallowedOuterByte(value) {
		return ErrInvalidMail
	}
	at := strings.LastIndexByte(value, '@')
	if at <= 0 || at == len(value)-1 {
		return ErrInvalidMail
	}
	local, domain := value[:at], value[at+1:]
	if strings.ContainsAny(domain, bareAddrDisallowed) {
		return ErrInvalidMail
	}
	if local[0] == '"' {
		return bareQuotedMailbox(value, local, domain)
	}
	if strings.ContainsAny(local, bareAddrDisallowed) {
		return ErrInvalidMail
	}
	address, err := mail.ParseAddress(value)
	if err != nil || address.Name != "" || address.Address != value {
		return ErrInvalidMail
	}
	return nil
}

func isPrintableASCII(value string) bool {
	for i := range len(value) {
		if value[i] < asciiSpace || value[i] > asciiTilde {
			return false
		}
	}
	return true
}

func hasDisallowedOuterByte(value string) bool {
	first, last := value[0], value[len(value)-1]
	return first == ' ' || last == ' ' || first == '<' || last == '>'
}

func bareQuotedMailbox(value, local, domain string) error {
	unquoted, ok := unquoteLocalPart(local)
	if !ok {
		return ErrInvalidMail
	}
	address, err := mail.ParseAddress(value)
	if err != nil || address.Name != "" || !matchesLocalDomain(address.Address, unquoted, domain) {
		return ErrInvalidMail
	}
	return nil
}

func matchesLocalDomain(addr, local, domain string) bool {
	return len(addr) == len(local)+1+len(domain) &&
		addr[len(local)] == '@' &&
		strings.HasPrefix(addr, local) &&
		strings.HasSuffix(addr, domain)
}

func unquoteLocalPart(local string) (string, bool) {
	if len(local) < minQuotedLocalLen || local[0] != '"' || local[len(local)-1] != '"' {
		return "", false
	}
	inner := local[1 : len(local)-1]
	var b strings.Builder
	b.Grow(len(inner))
	for i := 0; i < len(inner); i++ {
		ch := inner[i]
		switch ch {
		case '"':
			return "", false
		case '\\':
			i++
			if i >= len(inner) {
				return "", false
			}
			b.WriteByte(inner[i])
		default:
			b.WriteByte(ch)
		}
	}
	return b.String(), true
}
