package sspi

import (
	"bytes"
	"context"
	"errors"
	"math"
	"testing"
	"time"
)

type fakeSession struct {
	principal     string
	proof         Attributes
	offer         []byte
	steps, closes int
	queries       int
	sealed        bool
	fail          error
}

func (s *fakeSession) Initialize(context.Context, string, []byte, []byte, bool) ([]byte, bool, error) {
	s.steps++
	if s.fail != nil {
		return nil, false, s.fail
	}
	return []byte("synthetic token"), s.steps == 1, nil
}
func (s *fakeSession) Principal() (string, error) { return s.principal, s.fail }
func (s *fakeSession) Expiry() (time.Time, error) { return s.proof.Expires, s.fail }
func (s *fakeSession) Attributes(context.Context) (Attributes, error) {
	s.queries++
	return s.proof, s.fail
}

func (s *fakeSession) Wrap(body []byte, confidential bool, _ uint32) ([]byte, error) {
	s.sealed = confidential
	return bytes.Clone(body), s.fail
}

func (s *fakeSession) Unwrap(body []byte, _ uint32) ([]byte, bool, error) {
	if s.offer != nil {
		body, s.offer = s.offer, nil
	}
	return bytes.Clone(body), s.sealed, s.fail
}
func (s *fakeSession) Close() error { s.closes++; return s.fail }

func fakeProof() Attributes {
	return Attributes{
		Package: "Kerberos", Client: "app@EXAMPLE.TEST", Server: "ldap/dc.example.test",
		Mutual: true, Replay: true, Sequence: true, Integrity: true, Confidential: true,
		KeyBits: 256, Trailer: 32, Expires: time.Now().Add(time.Hour),
	}
}

func establishedContext(t *testing.T, sealed bool) (*Context, *fakeSession) {
	t.Helper()
	s := &fakeSession{principal: "app@EXAMPLE.TEST", proof: fakeProof(), offer: []byte{5, 1, 0, 0}}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	c := &Context{owned: s, ctx: ctx, cancel: cancel, target: "ldap/dc.example.test@EXAMPLE.TEST", principal: s.principal}
	t.Cleanup(func() { _ = c.DeleteSecContext() })
	if sealed {
		if err := c.RequireConfidentiality(); err != nil {
			t.Fatal(err)
		}
	}
	if _, more, err := c.InitSecContext("ldap/dc.example.test", nil); err != nil || !more {
		t.Fatal(more, err)
	}
	if _, more, err := c.InitSecContext("ldap/dc.example.test", []byte("AP-REP")); err != nil || more {
		t.Fatal(more, err)
	}
	return c, s
}

func TestOpaqueSSPIContextsNegotiateAndProtectRecords(t *testing.T) {
	for _, sealed := range []bool{false, true} {
		c, s := establishedContext(t, sealed)
		if _, err := c.NegotiateSaslAuth([]byte("offer"), ""); err != nil {
			t.Fatal(err)
		}
		if sealed {
			checkSealedRecords(t, c)
		} else if _, err := c.Wrap([]byte("plaintext")); err == nil {
			t.Fatal("unsealed context admitted records")
		}
		if err := c.DeleteSecContext(); err != nil {
			t.Fatal(err)
		}
		if err := c.DeleteSecContext(); err != nil || s.closes != 1 {
			t.Fatal(s.closes, err)
		}
	}
}

func checkSealedRecords(t *testing.T, c *Context) {
	t.Helper()
	send, receive, err := c.SealLimits()
	if err != nil || send != 65536-32 || receive != maxToken {
		t.Fatal(send, receive, err)
	}
	body := []byte("protected application message")
	token, err := c.Wrap(body)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := c.Unwrap(token)
	if err != nil || !bytes.Equal(plain, body) {
		t.Fatal(err)
	}
	c.sender = math.MaxUint32 + 1
	if _, wrapErr := c.Wrap(body); wrapErr == nil {
		t.Fatal("sender sequence wrapped")
	}
}

func TestSSPIMetadataRetainedFromExistingProofWithoutProviderWork(t *testing.T) {
	c, s := establishedContext(t, false)
	expected := c.Metadata()
	if !expected.Established || expected.Server != s.proof.Server ||
		expected.Expires != s.proof.Expires || expected.KeyBits != s.proof.KeyBits {
		t.Fatal("proof snapshot unavailable", expected)
	}
	s.proof.Server = "smtp/unrelated.example.test"
	s.proof.Expires = s.proof.Expires.Add(time.Hour)
	for range 10 {
		if c.Metadata() != expected || s.steps != 2 || s.queries != 1 {
			t.Fatal("metadata queried provider or reused mutable proof")
		}
	}
	if _, err := c.NegotiateSaslAuth([]byte("offer"), ""); err != nil {
		t.Fatal(err)
	}
	if c.Metadata() != expected {
		t.Fatal("negotiation discarded proof metadata")
	}
	if err := c.DeleteSecContext(); err != nil || c.Metadata() != expected {
		t.Fatal("deletion discarded nonsecret proof", err)
	}
}

func TestSSPIProofRejectsIdentityDowngradeAndUnusableProtection(t *testing.T) {
	for _, change := range []func(*Attributes){
		func(a *Attributes) { a.Package = "NTLM" }, func(a *Attributes) { a.Client = "other@EXAMPLE.TEST" },
		func(a *Attributes) { a.Server = "ldap/other.example.test" }, func(a *Attributes) { a.Mutual = false },
		func(a *Attributes) { a.Integrity = false }, func(a *Attributes) { a.Confidential = false },
		func(a *Attributes) { a.Delegated = true }, func(a *Attributes) { a.KeyBits = 40 },
		func(a *Attributes) { a.Expires = time.Now().Add(-time.Second) }, func(a *Attributes) { a.Trailer = 0 },
	} {
		s := &fakeSession{principal: "app@EXAMPLE.TEST", proof: fakeProof()}
		change(&s.proof)
		ctx, cancel := context.WithCancel(t.Context())
		c := &Context{owned: s, ctx: ctx, cancel: cancel, target: "ldap/dc.example.test@EXAMPLE.TEST", principal: s.principal, confidential: true}
		if _, _, err := c.InitSecContext(c.target, nil); err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.InitSecContext(c.target, []byte("AP-REP")); err == nil || s.closes != 1 {
			t.Fatal("invalid native proof accepted", s.proof, err)
		}
	}
	c, _ := establishedContext(t, true)
	if _, err := c.NegotiateSaslAuth([]byte("offer"), "alternate"); err == nil {
		t.Fatal("alternate authorization identity accepted")
	}
}

func TestSSPICleanupFailuresRetainNativeOwnersForRetry(t *testing.T) {
	c, s := establishedContext(t, false)
	cause := errors.New("synthetic native delete failure")
	s.fail = cause
	if err := c.DeleteSecContext(); !errors.Is(err, cause) || c.owned == nil {
		t.Fatal("native delete failure lost its owned context", err)
	}
	s.fail = nil
	if err := c.DeleteSecContext(); err != nil || c.owned != nil {
		t.Fatal("native context cleanup could not be retried", err)
	}
	s.fail = cause
	credential := &Credential{owned: s}
	if err := credential.Close(); !errors.Is(err, cause) || credential.owned == nil {
		t.Fatal("native credential cleanup failure lost its owner", err)
	}
	s.fail = nil
	if err := credential.Close(); err != nil || credential.owned != nil {
		t.Fatal("native credential cleanup could not be retried", err)
	}
}

func TestPartialNativeFactoriesReturnCleanupOwnership(t *testing.T) {
	cause := errors.New("synthetic partial native acquisition")
	s := &fakeSession{principal: "app@EXAMPLE.TEST", proof: fakeProof()}
	partial, err := newCredential(t.Context(), func(context.Context) (session, error) { return s, cause })
	if partial == nil || !errors.Is(err, cause) {
		t.Fatal("partial credential ownership was discarded", err)
	}
	if closeErr := partial.Close(); closeErr != nil || s.closes != 1 {
		t.Fatal("partial credential could not be cleaned up", closeErr)
	}
	credential := &Credential{
		owned: &fakeSession{}, principal: s.principal,
		create: func(context.Context) (session, error) { return s, cause },
	}
	value, err := credential.NewContext(t.Context(), "ldap/dc.example.test", nil)
	if value == nil || !errors.Is(err, cause) {
		t.Fatal("partial security context ownership was discarded", err)
	}
	if deleteErr := value.DeleteSecContext(); deleteErr != nil {
		t.Fatal(deleteErr)
	}
	_, cleanup, err := credential.ServiceTicket(t.Context(), "ldap/dc.example.test")
	if cleanup == nil || !errors.Is(err, cause) {
		t.Fatal("partial metadata context ownership was discarded", err)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if err := credential.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSSPICredentialAcquisitionAndServiceMetadata(t *testing.T) {
	count := 0
	create := func(context.Context) (session, error) {
		count++
		return &fakeSession{principal: "app@EXAMPLE.TEST", proof: fakeProof()}, nil
	}

	c, err := newCredential(t.Context(), create)
	if err != nil || c.Principal() != "app@EXAMPLE.TEST" {
		t.Fatal(err)
	}
	expiry, cleanup, err := c.ServiceTicket(t.Context(), "ldap/dc.example.test@EXAMPLE.TEST")
	if err != nil || !expiry.After(time.Now()) || cleanup == nil {
		t.Fatal(expiry, err)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatal("service operation did not own a separate native context")
	}
	c.create = func(context.Context) (session, error) { return &fakeSession{principal: "other@EXAMPLE.TEST"}, nil }
	if _, cleanup, err := c.ServiceTicket(t.Context(), "ldap/dc.example.test"); err == nil || cleanup == nil {
		t.Fatal("current logon change was silently accepted")
	} else if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.NewContext(t.Context(), "ldap/dc.example.test", nil); err == nil {
		t.Fatal("released credential created a context")
	}
	cause := errors.New("synthetic native acquisition error")
	if _, err := newCredential(t.Context(), func(context.Context) (session, error) { return nil, cause }); !errors.Is(err, cause) {
		t.Fatal(err)
	}
}
