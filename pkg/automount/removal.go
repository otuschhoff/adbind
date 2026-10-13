package automount

import (
	"crypto/sha256"
	"errors"
	"slices"
)

const maxRemovalIdentifiers = 2 * MaxMountPairs

// ConfirmRemovals accepts exact identifiers from the later compiled unit diff,
// not raw LDAP object deletions. Only separate scheduled successful reads can
// confirm removal; failed reads and manual observations reset pending evidence.
func (r *Reader) ConfirmRemovals(snapshot *Snapshot, identifiers []string, scheduled bool) (bool, error) {
	if r == nil {
		return false, errors.New("automount removal confirmation requires a reader")
	}
	r.removals.mu.Lock()
	defer r.removals.mu.Unlock()
	if r.active.Load() || snapshot == nil || snapshot.origin != r || snapshot.sequence != r.sequence.Load() || snapshot.SourceHash != r.sourceHash {
		r.removals.clear()
		r.removals.observed = r.sequence.Load()
		return false, errors.New("automount removal confirmation requires the latest complete snapshot from this reader")
	}
	if snapshot.sequence <= r.removals.observed {
		r.removals.clear()
		return false, errors.New("automount removal observation was already counted or invalidated")
	}
	r.removals.observed = snapshot.sequence
	if len(identifiers) > maxRemovalIdentifiers {
		r.removals.clear()
		return false, ErrLimit
	}
	ids := slices.Clone(identifiers)
	slices.Sort(ids)
	bytes := 0
	for index, id := range ids {
		bytes += len(id) + 32
		if !text(id, 4096, false) || index > 0 && ids[index-1] == id {
			r.removals.clear()
			return false, errors.New("automount removal identifiers must be nonempty, bounded and unique")
		}
		if bytes > MaxSnapshotBytes {
			r.removals.clear()
			return false, ErrLimit
		}
	}
	if len(ids) == 0 {
		r.removals.clear()
		return true, nil
	}
	if !scheduled {
		r.removals.clear()
		return false, nil
	}
	h := sha256.New()
	writeHash(h, string(r.sourceHash[:]))
	writeHash(h, ids...)
	var hash [32]byte
	copy(hash[:], h.Sum(nil))
	confirmed := r.removals.pending && r.removals.hash == hash
	r.removals.hash, r.removals.pending = hash, true
	return confirmed, nil
}

// ResetRemovalEvidence must also be called after compilation/publication errors.
func (r *Reader) ResetRemovalEvidence() {
	if r != nil {
		r.removals.mu.Lock()
		defer r.removals.mu.Unlock()
		r.removals.clear()
		r.removals.observed = r.sequence.Load()
	}
}
