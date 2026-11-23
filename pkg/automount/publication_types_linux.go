package automount

type publicationJournal struct {
	Version  int
	ID       string
	Exposed  bool
	Verified bool
	Stage    ArtifactIdentity
	Old, New Manifest
}

// PublicationPlan contains a preflighted change set tied to its publisher and
// current manifest. Do not mutate Changes before staging the plan.
type PublicationPlan struct {
	Changes   PublicationChanges
	publisher *Publisher
	old, next Manifest
	seal      [32]byte
}

// PublicationTransaction separates exposing files from acknowledging lifecycle
// success. A journaled change stays pending until commit or completed rollback.
type PublicationTransaction struct {
	publisher           *Publisher
	journal             publicationJournal
	applied, rolledBack bool
	noop                bool
}
