package directory

import (
	"errors"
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
// collision. Otherwise, the smallest unused integer >= minID is returned.
func AllocatePOSIXID(
	current string,
	requested, minID int,
	ownerAccount string,
	used map[int]string,
) (id, conflictOwner string, err error) {
	if requested == 0 && current != "" {
		return current, "", nil
	}
	if requested > 0 {
		if owner, taken := used[requested]; taken && !strings.EqualFold(owner, ownerAccount) {
			return "", owner, ErrPOSIXIDTaken
		}
		return strconv.Itoa(requested), "", nil
	}
	for candidate := minID; ; candidate++ {
		if _, taken := used[candidate]; !taken {
			return strconv.Itoa(candidate), "", nil
		}
	}
}
