package hostinfo

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

const maxResolvConfLineBytes = 64 * 1024

// parseResolvConf parses an /etc/resolv.conf-formatted stream and closes r.
// Comments introduced by '#' or ';' (in either order) are stripped. Both
// "search" and "domain" directives are recognized; the first domain argument
// of the last matching directive wins. Both scanner and Close errors are
// preserved via errors.Join, and any Close error clears the returned domain.
func parseResolvConf(r io.ReadCloser) (string, error) {
	if r == nil {
		return "", errors.New("resolv.conf reader is nil")
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, bufio.MaxScanTokenSize), maxResolvConfLineBytes)

	var domain string
	for scanner.Scan() {
		line := stripResolvConfComment(scanner.Text())
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if strings.EqualFold(fields[0], "search") || strings.EqualFold(fields[0], "domain") {
			domain = fields[1]
		}
	}

	scanErr := scanner.Err()
	if scanErr != nil {
		scanErr = fmt.Errorf("scan resolv.conf: %w", scanErr)
	}
	closeErr := r.Close()
	if closeErr != nil {
		closeErr = fmt.Errorf("close resolv.conf: %w", closeErr)
	}
	if err := errors.Join(scanErr, closeErr); err != nil {
		return "", err
	}
	return domain, nil
}

func stripResolvConfComment(line string) string {
	if idx := strings.IndexAny(line, "#;"); idx >= 0 {
		return line[:idx]
	}
	return line
}
