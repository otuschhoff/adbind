package handlers

import (
	"fmt"
	"math"
)

func wireCount(count int) (uint32, error) {
	if count < 0 || uint64(count) > math.MaxUint32 {
		return 0, fmt.Errorf("response count %d exceeds the wire range", count)
	}
	return uint32(count), nil
}
