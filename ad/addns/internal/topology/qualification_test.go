package topology

import (
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

func TestRecursionEvidenceRequiresResponse(t *testing.T) {
	t.Parallel()
	if err := RecursionEvidence(nil, "probe.example", dnsmessage.TypeA); !errors.Is(err, dns.ErrMalformed) {
		t.Fatalf("missing response: got %v, want malformed response", err)
	}
}

func TestNamespaceOnlyQualificationRetainsExactNamespaceProof(t *testing.T) {
	for _, mode := range []string{"valid", "missing", "irrelevant", "wrong-class", "alias-coowner", "refused"} {
		t.Run(mode, func(t *testing.T) {
			w := newTestWorld(t)
			address := netip.MustParseAddrPort("192.0.2.1:53")
			switch mode {
			case "refused":
				w.proof[address] = "non-dns"
			case "missing", "irrelevant", "wrong-class":
				w.proof[address] = "namespace-" + mode
			case "alias-coowner":
				w.proof[address] = "namespace-coowner"
			}
			var labels atomic.Int32
			owner := testOwner(t, w, func(options *Options) {
				options.SkipRecursionProbe, options.RecursionProbeZone = true, ""
				options.Label = func() (string, error) {
					labels.Add(1)
					return "", errors.New("must not generate a recursion label")
				}
			})
			err := owner.qualify(t.Context(), address)
			if mode == "valid" && err != nil || mode != "valid" && err == nil {
				t.Fatal("namespace proof result", mode, err)
			}
			if labels.Load() != 0 || w.count() != 1 {
				t.Fatal("namespace-only generated random names or extra wire work", labels.Load(), w.count())
			}
			for _, q := range w.requests {
				if strings.HasSuffix(q.name, "."+testProbeZone) {
					t.Fatal("external recursion probe", q)
				}
			}
			if mode != "valid" && !errors.Is(err, dns.ErrUnavailable) && !errors.Is(err, dns.ErrInconsistent) {
				t.Fatal("unclassified namespace failure", err)
			}
		})
	}
}
