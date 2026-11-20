package adclient_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/adclient"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

func TestReadProfileAllPagesConsumeOneBudget(t *testing.T) {
	t.Parallel()
	client, _, peer := profileClient(t, adclient.ReadProfile{PageSize: 1, OperationTimeout: 1100 * time.Millisecond}, "tls",
		func(id int64, request *ber.Packet) []byte {
			time.Sleep(700 * time.Millisecond)
			page := requestPage(t, request)
			cookie := []byte("next")
			if len(page.Cookie) != 0 {
				cookie = nil
			}
			return append(pinnedEntry(id, "CN=object,DC=example,DC=test", nil), profileDone(id, cookie, true)...)
		})
	start := time.Now()
	if rows, err := client.Search(t.Context(), profileRequest()); rows != nil || !errors.Is(err, context.DeadlineExceeded) ||
		peer.searches.Load() != 2 || time.Since(start) > 2*time.Second {
		t.Fatal("paging restarted its timeout or exposed a partial first page", rows, err, time.Since(start))
	}
}

func TestReadProfilePageSizeBelowAtAndAbove(t *testing.T) {
	t.Parallel()
	for _, count := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			client, _, _ := profileClient(t, adclient.ReadProfile{PageSize: 2}, "tls", func(id int64, request *ber.Packet) []byte {
				if page := requestPage(t, request); page == nil || page.PagingSize != 2 {
					t.Fatal("page size not applied to the request")
				}
				var body []byte
				for i := range count {
					body = append(body, pinnedEntry(id, fmt.Sprintf("CN=%d,DC=example,DC=test", i), nil)...)
				}
				return append(body, profileDone(id, nil, true)...)
			})
			rows, err := client.Search(t.Context(), profileRequest())
			if count <= 2 {
				if err != nil || len(rows) != count {
					t.Fatal("permitted page failed", rows, err)
				}
			} else if err == nil || rows != nil {
				t.Fatal("oversized page became complete success", rows, err)
			}
		})
	}
}

func TestReadProfileValueLimitIsPerResponseNotAcrossPages(t *testing.T) {
	t.Parallel()
	client, _, _ := profileClient(t, adclient.ReadProfile{PageSize: 1, MaxValues: 2}, "tls",
		func(id int64, request *ber.Packet) []byte {
			page := requestPage(t, request)
			cookie := []byte("second")
			if len(page.Cookie) != 0 {
				cookie = nil
			}
			return append(pinnedEntry(id, "CN=object,DC=example,DC=test",
				map[string][][]byte{"member;range=0-*": {{0xff}, {0x00}}}), profileDone(id, cookie, true)...)
		})
	if rows, err := client.Search(t.Context(), profileRequest()); err != nil || len(rows) != 2 {
		t.Fatal("per-response values were incorrectly aggregated across pages", rows, err)
	}
}

func TestReadProfileFacadeTimeoutIncludesAuthorization(t *testing.T) {
	t.Parallel()
	b, peer := newBroker(t), newBrokerPeer(t, "tls")
	entered := make(chan struct{})
	owner, _ := brokerClient(t, b, peer, func(options *adclient.Options) {
		options.ReadProfile = adclient.ReadProfile{OperationTimeout: 50 * time.Millisecond}
		options.Authentication = brokerAcquireFunc(func(ctx context.Context) (adclient.AuthenticationLease, error) {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		})
	})
	start := time.Now()
	if _, err := owner.Search(t.Context(), brokerSearch()); !errors.Is(err, context.DeadlineExceeded) ||
		time.Since(start) > time.Second || peer.dials.Load() != 0 {
		t.Fatal("authorization had a restarted/default budget", err)
	}

	<-entered
}

func TestReadProfileValuesAggregateAcrossEntriesAndAttributesWithinPage(t *testing.T) {
	t.Parallel()
	for _, count := range []int{2, 3, 4} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			client, _, _ := profileClient(t, adclient.ReadProfile{PageSize: 2, MaxAttributes: 2, MaxValues: 3}, "tls",
				func(id int64, _ *ber.Packet) []byte {
					var body []byte
					for entry := range 2 {
						attrs := map[string][][]byte{}
						for attribute := range min(2, count-entry*2) {
							attrs[fmt.Sprintf("a%d", attribute)] = [][]byte{{byte(entry), byte(attribute)}}
						}
						body = append(body, pinnedEntry(id, fmt.Sprintf("CN=%d,DC=example,DC=test", entry), attrs)...)
					}
					return append(body, profileDone(id, nil, true)...)
				})
			rows, err := client.Search(t.Context(), profileRequest())
			if count <= 3 {
				if err != nil || len(rows) != 2 {
					t.Fatal("permitted per-page distribution failed", rows, err)
				}
			} else if err == nil || rows != nil || !errors.Is(err, adldap.ErrCapacity) {
				t.Fatal("page values were bounded per attribute/entry instead of per response", rows, err)
			}
		})
	}
}
