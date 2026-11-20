package dnscache

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func cacheMessage(name string, ttl uint32) *dnsmessage.Message {
	question := dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	return &dnsmessage.Message{
		Header: dnsmessage.Header{Response: true, Authoritative: true}, Questions: []dnsmessage.Question{question},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: question.Class, TTL: ttl},
			Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
		}},
	}
}

func TestBoundedWireStorageAndDependencyReceipts(t *testing.T) {
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	now := func() time.Time { return time.Unix(0, clock.Load()) }
	var qualified atomic.Bool
	qualified.Store(true)
	cache := New(2, 4096, now, func(uint64, time.Time) bool { return qualified.Load() })
	first := cacheMessage("one.example.test.", 10)
	token := cache.Begin(1)
	started := now()
	clock.Add(int64(time.Second))
	lease := cache.Put(first.Questions[0], first, token, started, time.Hour)
	if !lease.Valid() {
		t.Fatal("fresh validated data has no lease")
	}
	snapshot, stored, ok := cache.Get(first.Questions[0], token)
	if !ok || snapshot == nil || len(snapshot.Answers) != 1 {
		t.Fatal("expected one cached answer", snapshot, ok)
	}
	if !stored.expires.Equal(started.Add(10*time.Second)) || snapshot.Answers[0].Header.TTL > 10 {
		t.Fatal("transport time extended DNS cache retention", stored, snapshot)
	}
	snapshot.Answers = nil
	if again, _, ok := cache.Get(first.Questions[0], token); !ok || again == nil || len(again.Answers) != 1 {
		t.Fatal("cache returned borrowed records")
	}
	qualified.Store(false)
	if _, _, hit := cache.Get(first.Questions[0], token); hit || lease.Valid() {
		t.Fatal("cached question bypassed expired qualification/topology")
	}
	qualified.Store(true)
	for _, name := range []string{"two.example.test.", "three.example.test."} {
		message := cacheMessage(name, 10)
		cache.Put(message.Questions[0], message, token, now(), time.Hour)
	}
	if entries, bytes := cache.wire.Snapshot(); entries != 2 || bytes > 4096 {
		t.Fatal("cache exceeded bounds", entries, bytes)
	}
	deps := &Dependencies{}
	deps.Add(lease)
	if !deps.Valid() {
		t.Fatal("entry eviction unnecessarily invalidated a valid discovery lease")
	}
	cache.Invalidate()
	if deps.Valid() || lease.Valid() {
		t.Fatal("invalidation left dependent topology fresh")
	}
	if receipt := cache.Put(first.Questions[0], first, token, now(), time.Hour); receipt.Valid() {
		t.Fatal("older producer resurrected invalidated cache state")
	}
	if entries, bytes := cache.wire.Snapshot(); entries != 0 || bytes != 0 {
		t.Fatal("invalidation retained wire memory", entries, bytes)
	}
	token = cache.Begin(2)
	lease = cache.Put(first.Questions[0], first, token, now(), time.Hour)
	if cache.Begin(1).cache != nil || !lease.Valid() {
		t.Fatal("older generation replaced newer cache")
	}
	cache.Close()
	if lease.Valid() {
		t.Fatal("closed cache authorized discovery reuse")
	}
	if entries, bytes := cache.wire.Snapshot(); entries != 0 || bytes != 0 {
		t.Fatal("Close retained answer bytes", entries, bytes)
	}
}

func TestZeroNegativeTTLAndIncompleteDependencies(t *testing.T) {
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	now := func() time.Time { return time.Unix(0, clock.Load()) }
	cache := New(4, 4096, now, func(uint64, time.Time) bool { return true })
	message := cacheMessage("absent.example.test.", 0)
	token := cache.Begin(1)
	if receipt := cache.Put(message.Questions[0], message, token, now(), time.Hour); receipt.Valid() {
		t.Fatal("zero TTL retained")
	}
	message.Answers = nil
	message.RCode = dnsmessage.RCodeNameError
	message.Authorities = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.test."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 300},
		Body:   &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.example.test."), MBox: dnsmessage.MustNewName("hostmaster.example.test."), MinTTL: 90},
	}}
	started := now()
	lease := cache.Put(message.Questions[0], message, token, started, time.Hour)
	if !lease.Valid() || lease.expires != started.Add(time.Minute) {
		t.Fatal("negative TTL not capped", lease)
	}
	clock.Add(int64(time.Minute))
	if _, _, hit := cache.Get(message.Questions[0], token); hit || lease.Valid() {
		t.Fatal("expired negative served")
	}
	deps := &Dependencies{}
	parent := &Dependencies{}
	deps.Add(Receipt{})
	deps.CopyTo(WithDependencies(context.Background(), parent))
	if parent.Valid() {
		t.Fatal("incomplete dependencies authorized successful discovery reuse")
	}
	soa, ok := message.Authorities[0].Body.(*dnsmessage.SOAResource)
	if !ok || soa == nil {
		t.Fatal("expected an SOA authority record")
	}
	soa.MinTTL = 0
	if cache.Put(message.Questions[0], message, token, now(), time.Hour).Valid() {
		t.Fatal("SOA zero negative TTL retained")
	}
}
