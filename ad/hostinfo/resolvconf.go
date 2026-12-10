package hostinfo

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

const (
	initialResolvConfBufBytes = 4096
	maxResolvConfLineBytes    = 64 * 1024
	maxResolvConfBytes        = 256 * 1024
	directiveSearch           = "search"
	directiveDomain           = "domain"
)

// parseResolvConf parses an /etc/resolv.conf-formatted stream and closes r.
// Comments introduced by '#' or ';' (in either order) are stripped. Both
// "search" and "domain" directives are recognized; the first domain argument
// of the last matching directive wins. Total input is bounded to
// maxResolvConfBytes; both scanner/size and Close errors are preserved via
// errors.Join, and any error clears the returned domain.
func parseResolvConf(r io.ReadCloser) (string, error) {
	if r == nil {
		return "", errors.New("resolv.conf reader is nil")
	}
	limited := &io.LimitedReader{R: r, N: maxResolvConfBytes + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 0, initialResolvConfBufBytes), maxResolvConfLineBytes)

	var domain string
	for scanner.Scan() {
		if arg, ok := parseResolvConfDirective(stripResolvConfComment(scanner.Text())); ok {
			domain = arg
		}
	}

	readErr := scanner.Err()
	if readErr != nil {
		readErr = fmt.Errorf("scan resolv.conf: %w", readErr)
	} else if limited.N == 0 {
		readErr = fmt.Errorf("resolv.conf exceeds %d byte limit", maxResolvConfBytes)
	}

	closeErr := r.Close()
	if closeErr != nil {
		closeErr = fmt.Errorf("close resolv.conf: %w", closeErr)
	}
	if err := errors.Join(readErr, closeErr); err != nil {
		return "", err
	}
	return domain, nil
}

func parseResolvConfDirective(line string) (string, bool) {
	directive, rest := nextField(line)
	if !strings.EqualFold(directive, directiveSearch) && !strings.EqualFold(directive, directiveDomain) {
		return "", false
	}
	arg, _ := nextField(rest)
	if arg == "" {
		return "", false
	}
	return arg, true
}

func nextField(s string) (string, string) {
	s = strings.TrimLeftFunc(s, unicode.IsSpace)
	if s == "" {
		return "", ""
	}
	idx := strings.IndexFunc(s, unicode.IsSpace)
	if idx < 0 {
		return s, ""
	}
	return s[:idx], s[idx:]
}

func stripResolvConfComment(line string) string {
	if idx := strings.IndexAny(line, "#;"); idx >= 0 {
		return line[:idx]
	}
	return line
}
