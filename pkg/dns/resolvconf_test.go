package dns

import (
	"bufio"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

type resolverReadCloser struct {
	io.Reader
	closeErr error
	closed   bool
}

func (reader *resolverReadCloser) Close() error { reader.closed = true; return reader.closeErr }

type resolverFailedReader struct{ cause error }

func (reader resolverFailedReader) Read(body []byte) (int, error) {
	return copy(body, "nameserver 198.51.100.53\n"), reader.cause
}

func TestResolverConfigFailuresDiscardPartialServers(t *testing.T) {
	cause := errors.New("synthetic private read failure")
	for _, test := range []struct {
		name              string
		reader            io.Reader
		openErr, closeErr error
		stage             string
	}{
		{"open", nil, cause, nil, "open"},
		{"read", resolverFailedReader{cause}, nil, nil, "read"},
		{"scan", strings.NewReader("nameserver 198.51.100.53\n" + strings.Repeat("x", bufio.MaxScanTokenSize)), nil, nil, "scan"},
		{"size", strings.NewReader(strings.Repeat("#\n", maximumResolverConfigBytes/2) + "\n"), nil, nil, "size"},
		{"close", strings.NewReader("nameserver 198.51.100.53\n"), nil, cause, "close"},
		{"read-and-close", resolverFailedReader{cause}, nil, io.ErrClosedPipe, "read"},
	} {
		t.Run(test.name, func(t *testing.T) {
			file := &resolverReadCloser{Reader: test.reader, closeErr: test.closeErr}
			open := func() (io.ReadCloser, error) { return file, test.openErr }
			var reports []error
			servers := loadResolverConfig(open, func(err error) { reports = append(reports, err) })
			var failure *resolverConfigError
			if servers != nil || len(reports) != 1 || !errors.As(reports[0], &failure) || failure.stage != test.stage {
				t.Fatalf("partial data/error became success: %v %v", servers, reports)
			}
			if test.openErr == nil && !file.closed {
				t.Fatal("resolver input was not closed")
			}
			if test.name == "read" || test.name == "close" || test.name == "open" {
				if !errors.Is(reports[0], cause) {
					t.Fatal("original cause was lost")
				}
			}
			if test.name == "read-and-close" && (!errors.Is(reports[0], cause) || !errors.Is(reports[0], io.ErrClosedPipe)) {
				t.Fatal("independent read/close cause lost")
			}
		})
	}
}

func TestResolverConfigValidInputsAndBounds(t *testing.T) {
	servers, err := parseResolverConfig(strings.NewReader("# comment\r\n ; comment\nnameserver 198.51.100.53 # comment\nnameserver 2001:db8::53\nnameserver 198.51.100.53\nsearch example.test\n"))
	if err != nil || !slices.Equal(servers, []string{"198.51.100.53", "2001:db8::53"}) {
		t.Fatalf("%v %v", servers, err)
	}
	for _, body := range []string{"", strings.Repeat("#\n", maximumResolverConfigBytes/2), strings.Repeat("#", bufio.MaxScanTokenSize-1) + "\n"} {
		reports := 0
		file := &resolverReadCloser{Reader: strings.NewReader(body)}
		result := loadResolverConfig(func() (io.ReadCloser, error) { return file, nil }, func(error) { reports++ })
		if len(result) != 0 || reports != 0 || !file.closed {
			t.Fatalf("valid empty/boundary input rejected: servers=%v reports=%d", result, reports)
		}
	}
}

type resolverConfigTopology struct{}

func (resolverConfigTopology) Domains() []string          { return []string{"example.test"} }
func (resolverConfigTopology) DNSServers(string) []string { return []string{"192.0.2.53"} }

func TestResolverConfigFallbackSelection(t *testing.T) {
	saved := snapshotTopology().provider
	t.Cleanup(func() { SetTopologyDNSProvider(saved) })
	for _, test := range []struct {
		name, body, fallback string
		topology             bool
		wantOS               []string
		reports              int
	}{
		{"valid", "nameserver 198.51.100.53\n", "203.0.113.53", false, []string{"198.51.100.53"}, 0},
		{"empty", "", "203.0.113.53", false, []string{"203.0.113.53"}, 0},
		{"scanner-failure", "nameserver 198.51.100.53\n" + strings.Repeat("x", bufio.MaxScanTokenSize), "203.0.113.53", false, []string{"203.0.113.53"}, 1},
		{"topology", "", "203.0.113.53", true, nil, 0},
		{"invalid-fallback", "", "127.0.0.1", false, nil, 0},
		{"no-fallback", "", "", false, nil, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			SetTopologyDNSProvider(nil)
			if test.topology {
				SetTopologyDNSProvider(resolverConfigTopology{})
			}
			reports := 0
			load := func() []string {
				return loadResolverConfig(func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(test.body)), nil }, func(error) { reports++ })
			}
			resolver := newResolverWithOSLoader(ResolverOptions{BootstrapFallbackDNS: test.fallback}, load)
			got := resolver.GetServerTierManager().OSServers()
			if !slices.Equal(got, test.wantOS) || reports != test.reports {
				t.Fatalf("fallback selection: %v reports=%d", got, reports)
			}
			if test.topology && len(resolver.GetServerTierManager().DomainServers("example.test")) != 1 {
				t.Fatal("topology was discarded")
			}
		})
	}
}
