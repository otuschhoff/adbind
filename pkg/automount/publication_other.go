//go:build !linux

package automount

import "context"

// Publisher is an inert compatibility type outside Linux.
type Publisher struct{}

// PublicationPlan contains the affected set; publication is unsupported outside Linux.
type PublicationPlan struct {
	Changes PublicationChanges
}

// PublicationTransaction is an inert compatibility type outside Linux.
type PublicationTransaction struct {
	_ [0]func() // Keep transactions non-comparable on every platform.
}

// OpenPublisher returns ErrUnsupported without acquiring a host lock.
func OpenPublisher(context.Context, PublisherDependencies) (*Publisher, error) {
	return nil, ErrUnsupported
}

// Close succeeds without releasing any resources on this platform.
func (p *Publisher) Close() error { return nil }

// State returns an empty summary and ErrUnsupported outside Linux.
func (p *Publisher) State(context.Context) (PublicationState, error) {
	return PublicationState{}, ErrUnsupported
}

// Plan returns ErrUnsupported without inspecting the host.
func (p *Publisher) Plan(context.Context, *Generation) (*PublicationPlan, error) {
	return nil, ErrUnsupported
}

// Stage returns ErrUnsupported without creating artifacts or a journal.
func (p *Publisher) Stage(context.Context, *PublicationPlan) (*PublicationTransaction, error) {
	return nil, ErrUnsupported
}

// Recover returns ErrUnsupported without inspecting durable state.
func (p *Publisher) Recover(context.Context) (*PublicationTransaction, error) {
	return nil, ErrUnsupported
}

// Changes returns an empty change set because no transactions can be staged
// on this platform.
func (tx *PublicationTransaction) Changes() PublicationChanges { return PublicationChanges{} }

// Apply returns ErrUnsupported without exposing artifacts.
func (tx *PublicationTransaction) Apply(context.Context) error { return ErrUnsupported }

// Commit returns ErrUnsupported without updating a manifest.
func (tx *PublicationTransaction) Commit(context.Context) error { return ErrUnsupported }

// Rollback returns ErrUnsupported without changing artifacts.
func (tx *PublicationTransaction) Rollback(context.Context) error { return ErrUnsupported }

// FinishRollback returns ErrUnsupported without touching a journal.
func (tx *PublicationTransaction) FinishRollback(context.Context) error { return ErrUnsupported }
