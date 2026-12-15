package directory

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// ErrPOSIXIDTaken is returned by [AllocatePOSIXID] when an explicitly
// requested uidNumber or gidNumber is already assigned to another account.
var ErrPOSIXIDTaken = errors.New("directory: POSIX ID already assigned")

// AllocatePOSIXID selects or validates a POSIX uidNumber/gidNumber against a
// map of currently used IDs (id -> owner sAMAccountName).
//
// When requested == 0 and current != "", current is preserved unchanged.
// When requested > 0, it is validated against used (allowing re-assignment to
// ownerAccount, case-insensitively) and returns ("", owner, ErrPOSIXIDTaken) on
// collision. Otherwise, the smallest unused integer in [minID, math.MaxInt32]
// is returned. Negative or out-of-range inputs return [ErrMalformed].
func AllocatePOSIXID(
	current string,
	requested, minID int,
	ownerAccount string,
	used map[int]string,
) (string, string, error) {
	if requested < 0 || requested > math.MaxInt32 {
		return "", "", fmt.Errorf("requested POSIX ID %d out of range: %w", requested, ErrMalformed)
	}
	if requested == 0 && current != "" {
		return current, "", nil
	}
	if requested > 0 {
		if owner, taken := used[requested]; taken && !strings.EqualFold(owner, ownerAccount) {
			return "", owner, ErrPOSIXIDTaken
		}
		return strconv.Itoa(requested), "", nil
	}
	if minID < 0 || minID > math.MaxInt32 {
		return "", "", fmt.Errorf("minimum POSIX ID %d out of range: %w", minID, ErrMalformed)
	}
	for candidate := minID; ; candidate++ {
		if _, taken := used[candidate]; !taken {
			return strconv.Itoa(candidate), "", nil
		}
		if candidate == math.MaxInt32 {
			return "", "", fmt.Errorf("POSIX ID range exhausted at %d: %w", math.MaxInt32, ErrMalformed)
		}
	}
}
