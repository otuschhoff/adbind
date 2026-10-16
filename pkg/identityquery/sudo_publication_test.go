package identityquery

import (
	"context"
	"testing"
)

func TestSudoFinalIdentityFenceCannotPublishRetiredGeneration(t *testing.T) {
	for _, name := range []string{"alice", "missing"} {
		s := sudoService(t, nil)
		s.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
			backend := fixtureBackend()
			backend.ctx = ctx
			return backend, func() error { s.Retire(); return nil }
		}
		if records, err := s.SudoRules(t.Context(), name, 1001, false); CodeOf(err) != Busy || records != nil {
			t.Fatal("generation retired by final identity fence published sudo rules or absence", name, records, err)
		}
	}
}
