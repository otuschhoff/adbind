package multidc

// ReplicaChange classifies a row-level difference between two domain
// controllers observed during a strict multi-DC read.
const (
	DiffExtra   = "extra"
	DiffMissing = "missing"
	DiffChanged = "changed"
)

// ReplicaDiff records a single key-level divergence between a reference
// controller and another observed controller.
type ReplicaDiff struct {
	Reference  string
	Controller string
	Key        string
	Change     string
}

// CompareReplicaSets performs a sorted merge-comparison of refRows against
// obsRows (both sorted ascending by key(item) without duplicates), appending
// up to maxDiffs divergences into existing and reporting whether the diff list
// was truncated. When maxDiffs <= 0, all differences are recorded.
func CompareReplicaSets[T any](
	existing []ReplicaDiff,
	refHost string,
	refRows []T,
	obsHost string,
	obsRows []T,
	key func(T) string,
	equal func(T, T) bool,
	maxDiffs int,
) ([]ReplicaDiff, bool) {
	diffs := existing
	truncated := false
	appendDiff := func(k, change string) {
		if maxDiffs > 0 && len(diffs) >= maxDiffs {
			truncated = true
			return
		}
		diffs = append(diffs, ReplicaDiff{
			Reference:  refHost,
			Controller: obsHost,
			Key:        k,
			Change:     change,
		})
	}

	i, j := 0, 0
	for i < len(refRows) || j < len(obsRows) {
		switch {
		case i == len(refRows) || (j < len(obsRows) && key(obsRows[j]) < key(refRows[i])):
			appendDiff(key(obsRows[j]), DiffExtra)
			j++
		case j == len(obsRows) || key(refRows[i]) < key(obsRows[j]):
			appendDiff(key(refRows[i]), DiffMissing)
			i++
		default:
			if !equal(refRows[i], obsRows[j]) {
				appendDiff(key(refRows[i]), DiffChanged)
			}
			i++
			j++
		}
	}
	return diffs, truncated
}
