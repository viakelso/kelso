// Package literal finds fixed strings in one pass over a text, and runs a pattern only where its text can match. It
// changes what a search costs, never what it finds.
package literal

import (
	"fmt"
	"strings"
)

// Set is a list of strings of at least two bytes to look for together.
type Set struct {
	lits []string
	// first is, for the first byte of a string, the row of second that holds its second byte (0: no string begins so);
	// second is the index in buckets of the strings that begin with those two bytes (0: none).
	first   [256]uint8
	second  [][256]uint16
	buckets [][]int32
}

// NewSet returns the set of lits. It panics on a string shorter than two bytes.
func NewSet(lits []string) *Set {
	s := &Set{lits: lits, second: make([][256]uint16, 1), buckets: make([][]int32, 1)}
	for i, l := range lits {
		if len(l) < 2 {
			panic(fmt.Sprintf("literal: %q is shorter than two bytes", l)) //nolint:forbidigo // sets are made at start, from strings in the code
		}
		row := s.first[l[0]]
		if row == 0 {
			row = uint8(len(s.second)) //nolint:gosec // at most one row for each byte value but 0
			s.first[l[0]] = row
			s.second = append(s.second, [256]uint16{})
		}
		b := s.second[row][l[1]]
		if b == 0 {
			b = uint16(len(s.buckets)) //nolint:gosec // at most one bucket for each string
			s.second[row][l[1]] = b
			s.buckets = append(s.buckets, nil)
		}
		s.buckets[b] = append(s.buckets[b], int32(i))
	}
	return s
}

// Each calls fn with the offset and the index of every occurrence of a string of the set in text, overlapping ones
// too, by offset. It stops when fn returns false.
func (s *Set) Each(text string, fn func(at, lit int) bool) {
	for i := 0; i+1 < len(text); i++ {
		row := s.first[text[i]]
		if row == 0 {
			continue
		}
		b := s.second[row][text[i+1]]
		if b == 0 {
			continue
		}
		for _, l := range s.buckets[b] {
			if strings.HasPrefix(text[i:], s.lits[l]) && !fn(i, int(l)) {
				return
			}
		}
	}
}

// All returns the offsets of every occurrence of each string of the set, overlapping ones too: All(text)[i] are those of
// the string i, in order. It returns nil when there is none.
func (s *Set) All(text string) [][]int {
	var out [][]int
	s.Each(text, func(at, lit int) bool {
		if out == nil {
			out = make([][]int, len(s.lits))
		}
		out[lit] = append(out[lit], at)
		return true
	})
	return out
}

// Contains reports whether text has a string of the set.
func (s *Set) Contains(text string) bool {
	found := false
	s.Each(text, func(int, int) bool {
		found = true
		return false
	})
	return found
}
