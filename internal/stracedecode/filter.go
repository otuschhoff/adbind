package stracedecode

import (
	"cmp"
	"slices"
	"sort"
)

type filterInterval[T int | uint32] struct {
	first, last T
}

// rangeFilter stores sorted, non-overlapping inclusive intervals.
type rangeFilter[T int | uint32] []filterInterval[T]

func (f rangeFilter[T]) normalize() rangeFilter[T] {
	if len(f) < 2 {
		return f
	}
	slices.SortFunc(f, func(a, b filterInterval[T]) int {
		return cmp.Compare(a.first, b.first)
	})
	n := 0
	for _, current := range f {
		if n > 0 && current.first <= f[n-1].last {
			f[n-1].last = max(f[n-1].last, current.last)
			continue
		}
		f[n] = current
		n++
	}
	return f[:n]
}

func (f rangeFilter[T]) contains(value T) bool {
	i := sort.Search(len(f), func(i int) bool { return f[i].last >= value })
	return i < len(f) && f[i].first <= value
}

func (f rangeFilter[T]) allows(value T) bool {
	return len(f) == 0 || f.contains(value)
}
