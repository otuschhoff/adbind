package dns

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/otuschhoff/adbind/pkg/logging"
)

const maximumResolverConfigBytes = 1 << 20

type resolverConfigError struct {
	stage string
	err   error
}

func (err *resolverConfigError) Error() string {
	return fmt.Sprintf("OS resolver %s: %v", err.stage, err.err)
}
func (err *resolverConfigError) Unwrap() error { return err.err }

func loadOSDNSServersFromResolvConf() []string {
	return loadResolverConfig(func() (io.ReadCloser, error) { return os.Open("/etc/resolv.conf") }, func(err error) {
		var failure *resolverConfigError
		stage := "read"
		if errors.As(err, &failure) {
			stage = failure.stage
		}
		logging.Warnf("[DNS-SERVERS] OS resolver configuration unavailable (stage=%s); using topology/configured fallback where available", stage)
	})
}

func loadResolverConfig(open func() (io.ReadCloser, error), report func(error)) []string {
	servers, err := readResolverConfig(open)
	if err != nil {
		report(err)
		return nil
	}
	return servers
}

func readResolverConfig(open func() (io.ReadCloser, error)) (servers []string, err error) {
	file, err := open()
	if err != nil {
		return nil, &resolverConfigError{"open", err}
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			err = errors.Join(err, &resolverConfigError{"close", closeErr})
			servers = nil
		}
	}()
	return parseResolverConfig(file)
}

func parseResolverConfig(reader io.Reader) ([]string, error) {
	body, err := io.ReadAll(io.LimitReader(reader, maximumResolverConfigBytes+1))
	if err != nil {
		return nil, &resolverConfigError{"read", err}
	}
	if len(body) > maximumResolverConfigBytes {
		return nil, &resolverConfigError{"size", errors.New("resolver configuration exceeds 1 MiB")}
	}
	var servers []string
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(bytes.NewReader(body))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			addr := fields[1]
			if _, ok := seen[addr]; !ok {
				seen[addr] = struct{}{}
				servers = append(servers, addr)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, &resolverConfigError{"scan", err}
	}
	return servers, nil
}
