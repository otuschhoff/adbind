package hostinfo

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestHostDomain(t *testing.T) {
	t.Parallel()

	cases := []struct {
		host string
		want string
	}{
		{host: "web01.example.com", want: "example.com"},
		{host: "WEB01.Example.COM.", want: "example.com"},
		{host: "  app.sub.corp.example.test.  ", want: "sub.corp.example.test"},
		{host: "web01", want: ""},
		{host: "web01.", want: ""},
		{host: ".example.com", want: ""},
		{host: "", want: ""},
		{host: "web01.localdomain", want: ""},
		{host: "web01.LOCALDOMAIN.", want: ""},
		{host: "web01.localhost", want: ""},
		{host: "web01.LocalHost.", want: ""},
		{host: "web01..example.com", want: ""},
		{host: "web01.bad domain", want: ""},
		{host: "-web01.example.com", want: ""},
	}
	for _, tc := range cases {
		if got := HostDomain(tc.host); got != tc.want {
			t.Errorf("HostDomain(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestDiscoverHostOverrideAndQualification(t *testing.T) {
	t.Parallel()

	domainCalled := false
	failDomain := func() (string, error) {
		domainCalled = true
		return "", errors.New("should not consult platform domain")
	}

	t.Run("override normalizes and qualifies shortname", func(t *testing.T) {
		t.Parallel()
		info, err := discoverHost(t.Context(), " Example.COM. ", func() (string, error) {
			return "Web01", nil
		}, failDomain)
		if err != nil {
			t.Fatalf("discoverHost: %v", err)
		}
		if info.FQDN != "web01.example.com" || info.Domain != "example.com" {
			t.Fatalf("got %+v, want {web01.example.com example.com}", info)
		}
	})

	t.Run("override qualifies localdomain hostname", func(t *testing.T) {
		t.Parallel()
		info, err := discoverHost(t.Context(), "corp.example.test", func() (string, error) {
			return "ws01.localdomain", nil
		}, failDomain)
		if err != nil {
			t.Fatalf("discoverHost: %v", err)
		}
		if info.FQDN != "ws01.corp.example.test" || info.Domain != "corp.example.test" {
			t.Fatalf("got %+v, want {ws01.corp.example.test corp.example.test}", info)
		}
	})

	t.Run("override keeps existing FQDN host", func(t *testing.T) {
		t.Parallel()
		info, err := discoverHost(t.Context(), "Override.Example.TEST.", func() (string, error) {
			return "ws01.other.example.test.", nil
		}, failDomain)
		if err != nil {
			t.Fatalf("discoverHost: %v", err)
		}
		if info.FQDN != "ws01.other.example.test" || info.Domain != "override.example.test" {
			t.Fatalf("got %+v, want {ws01.other.example.test override.example.test}", info)
		}
	})

	t.Run("invalid override fails without wrapping ErrHostDomainUnavailable", func(t *testing.T) {
		t.Parallel()
		for _, bad := range []string{"   ", "bad domain", "example..com", "-bad.com", "bad\n.com"} {
			_, err := discoverHost(t.Context(), bad, func() (string, error) {
				return "web01", nil
			}, failDomain)
			if err == nil {
				t.Errorf("discoverHost(override=%q) succeeded, want error", bad)
			}
			if errors.Is(err, ErrHostDomainUnavailable) {
				t.Errorf("discoverHost(override=%q) err=%v must not wrap ErrHostDomainUnavailable", bad, err)
			}
		}
	})

	if domainCalled {
		t.Fatal("PlatformDomain should not have been called when override was supplied")
	}
}

func TestDiscoverHostFQDNFallbackAndCancellation(t *testing.T) {
	t.Parallel()

	t.Run("nil context rejected", func(t *testing.T) {
		t.Parallel()
		var nilCtx context.Context
		if _, err := DiscoverHost(nilCtx, ""); err == nil || errors.Is(err, ErrHostDomainUnavailable) {
			t.Fatalf("DiscoverHost(nil) err = %v, want non-unavailable error", err)
		}
	})

	t.Run("FQDN hostname skips PlatformDomain", func(t *testing.T) {
		t.Parallel()
		info, err := discoverHost(t.Context(), "", func() (string, error) {
			return "APP01.Corp.Example.TEST.", nil
		}, func() (string, error) {
			t.Fatal("PlatformDomain should not be called for FQDN hostname")
			return "", nil
		})
		if err != nil {
			t.Fatalf("discoverHost: %v", err)
		}
		if info.FQDN != "app01.corp.example.test" || info.Domain != "corp.example.test" {
			t.Fatalf("got %+v", info)
		}
	})

	t.Run("canceled context before suffix fallback returns context.Canceled", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		_, err := discoverHost(ctx, "", func() (string, error) {
			cancel()
			return "shortnode", nil
		}, func() (string, error) {
			t.Fatal("PlatformDomain should not be called after cancellation")
			return "", nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if errors.Is(err, ErrHostDomainUnavailable) {
			t.Fatalf("canceled err = %v must not wrap ErrHostDomainUnavailable", err)
		}
	})

	t.Run("short hostname falls back to PlatformDomain", func(t *testing.T) {
		t.Parallel()
		info, err := discoverHost(t.Context(), "", func() (string, error) {
			return "shortnode", nil
		}, func() (string, error) {
			return "Corp.Example.TEST.", nil
		})
		if err != nil {
			t.Fatalf("discoverHost: %v", err)
		}
		if info.FQDN != "shortnode.corp.example.test" || info.Domain != "corp.example.test" {
			t.Fatalf("got %+v", info)
		}
	})

	t.Run("missing or unusable PlatformDomain wraps ErrHostDomainUnavailable", func(t *testing.T) {
		t.Parallel()
		for _, dom := range []string{"", "   ", "localdomain", "localhost", "bad domain"} {
			_, err := discoverHost(t.Context(), "", func() (string, error) {
				return "shortnode", nil
			}, func() (string, error) {
				return dom, nil
			})
			if !errors.Is(err, ErrHostDomainUnavailable) {
				t.Errorf("PlatformDomain=%q: err = %v, want ErrHostDomainUnavailable", dom, err)
			}
		}

		underlying := errors.New("resolv.conf missing")
		_, err := discoverHost(t.Context(), "", func() (string, error) {
			return "shortnode", nil
		}, func() (string, error) {
			return "", underlying
		})
		if !errors.Is(err, ErrHostDomainUnavailable) || !errors.Is(err, underlying) {
			t.Fatalf("errored PlatformDomain: err = %v, want both ErrHostDomainUnavailable and underlying", err)
		}
	})
}

type stubReadCloser struct {
	r        io.Reader
	readErr  error
	closeErr error
}

func (s *stubReadCloser) Read(p []byte) (int, error) {
	if s.r != nil {
		n, err := s.r.Read(p)
		if n > 0 || !errors.Is(err, io.EOF) {
			return n, err
		}
	}
	if s.readErr != nil {
		return 0, s.readErr
	}
	return 0, io.EOF
}

func (s *stubReadCloser) Close() error {
	return s.closeErr
}

func TestParseResolvConf(t *testing.T) {
	t.Parallel()

	t.Run("comments and last directive precedence", func(t *testing.T) {
		t.Parallel()
		content := strings.Join([]string{
			"# leading hash comment; with semicolon",
			"; leading semicolon comment # with hash",
			"nameserver 198.51.100.1",
			"domain first.example.test # inline hash",
			"search second.example.test third.example.test ; inline semi",
			"domain final.example.test ; semi before # hash",
		}, "\n")
		got, err := parseResolvConf(&stubReadCloser{r: strings.NewReader(content)})
		if err != nil || got != "final.example.test" {
			t.Fatalf("parseResolvConf = (%q, %v), want (final.example.test, nil)", got, err)
		}

		// When search appears after domain, search's first domain wins.
		content2 := "domain first.example.test\nsearch winner.example.test backup.example.test\n"
		got2, err := parseResolvConf(&stubReadCloser{r: strings.NewReader(content2)})
		if err != nil || got2 != "winner.example.test" {
			t.Fatalf("parseResolvConf search-last = (%q, %v), want (winner.example.test, nil)", got2, err)
		}
	})

	t.Run("missing suffix returns empty string", func(t *testing.T) {
		t.Parallel()
		got, err := parseResolvConf(&stubReadCloser{r: strings.NewReader("nameserver 198.51.100.1\n# search commented.out\n")})
		if err != nil || got != "" {
			t.Fatalf("parseResolvConf empty = (%q, %v), want (\"\", nil)", got, err)
		}
	})

	t.Run("close error clears domain and fails closed", func(t *testing.T) {
		t.Parallel()
		closeErr := errors.New("close failed")
		got, err := parseResolvConf(&stubReadCloser{
			r:        strings.NewReader("search example.test\n"),
			closeErr: closeErr,
		})
		if got != "" || !errors.Is(err, closeErr) {
			t.Fatalf("close error: got (%q, %v), want (\"\", closeErr)", got, err)
		}
	})

	t.Run("scan and close errors both preserved", func(t *testing.T) {
		t.Parallel()
		scanErr := errors.New("read failed")
		closeErr := errors.New("close failed")
		got, err := parseResolvConf(&stubReadCloser{
			r:        strings.NewReader("search example.test\n"),
			readErr:  scanErr,
			closeErr: closeErr,
		})
		if got != "" || !errors.Is(err, scanErr) || !errors.Is(err, closeErr) {
			t.Fatalf("combined errors: got (%q, %v), want (\"\", both scanErr and closeErr)", got, err)
		}
	})

	t.Run("oversized resolv.conf fails closed and preserves close error", func(t *testing.T) {
		t.Parallel()
		closeErr := errors.New("close failed")
		// Build > maxResolvConfBytes of valid comment lines plus a search directive.
		line := "# " + strings.Repeat("x", 100) + "\n"
		oversized := "search example.test\n" + strings.Repeat(line, (maxResolvConfBytes/len(line))+2)
		got, err := parseResolvConf(&stubReadCloser{
			r:        strings.NewReader(oversized),
			closeErr: closeErr,
		})
		if got != "" || err == nil || !errors.Is(err, closeErr) || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("oversized resolv.conf: got (%q, %v), want empty domain, size error, and closeErr", got, err)
		}
	})
}

func TestPlatformHostnameSmoke(t *testing.T) {
	t.Parallel()

	host, err := PlatformHostname()
	if err != nil || strings.TrimSpace(host) == "" {
		t.Fatalf("PlatformHostname() = (%q, %v), want non-empty hostname", host, err)
	}
}
