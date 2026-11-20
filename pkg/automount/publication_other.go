//go:build !linux

package automount

import "context"

type Publisher struct{}

func OpenPublisher(context.Context, PublisherDependencies) (*Publisher, error) {
	return nil, ErrUnsupported
}
func (p *Publisher) Close() error { return nil }
func (p *Publisher) State(context.Context) (PublicationState, error) {
	return PublicationState{}, ErrUnsupported
}

func (p *Publisher) Plan(context.Context, *Generation) (*PublicationPlan, error) {
	return nil, ErrUnsupported
}

func (p *Publisher) Stage(context.Context, *PublicationPlan) (*PublicationTransaction, error) {
	return nil, ErrUnsupported
}

func (p *Publisher) Recover(context.Context) (*PublicationTransaction, error) {
	return nil, ErrUnsupported
}

func (tx *PublicationTransaction) Changes() PublicationChanges          { return PublicationChanges{} }
func (tx *PublicationTransaction) Apply(context.Context) error          { return ErrUnsupported }
func (tx *PublicationTransaction) Commit(context.Context) error         { return ErrUnsupported }
func (tx *PublicationTransaction) Rollback(context.Context) error       { return ErrUnsupported }
func (tx *PublicationTransaction) FinishRollback(context.Context) error { return ErrUnsupported }
