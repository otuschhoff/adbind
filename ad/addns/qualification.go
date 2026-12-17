package addns

// QualificationPolicy is copied at construction and cannot be changed through
// a borrowed client. It governs candidate proof and admitted data questions.
type QualificationPolicy string

const (
	// QualificationNamespaceAndRecursion requires candidates to prove both AD
	// namespace service and external recursion using RecursionProbeZone.
	QualificationNamespaceAndRecursion QualificationPolicy = "namespace_and_recursion"
	// QualificationNamespaceOnly requires AD namespace proof, issues no external
	// recursion probes, and confines data questions and CNAME chains to Domain.
	QualificationNamespaceOnly QualificationPolicy = "namespace_only"
	// QualificationOptimistic is the default, including the zero policy.
	// Candidates prove AD namespace service only, then resolve internal and
	// external names without advance recursion qualification.
	QualificationOptimistic QualificationPolicy = "optimistic"
)
