package longread

import (
	"slices"
	"time"
)

// Gap says what a read can't show, or where it may have missed something (39 When something may be missing).
type Gap struct {
	What  string    `json:"what"`
	Time  time.Time `json:"time,omitzero"`
	IDs   []string  `json:"ids,omitempty" doc:"The items it is about. Absent when it may be any, or too many to list."`
	Kinds []string  `json:"kinds,omitempty"`
	Days  int       `json:"days,omitempty"`
}

// Words of Gap.What. A connector may add its own.
const (
	GapThreadsBefore = "threads_before"
	GapDeletions     = "deletions"
	GapEdits         = "edits"
	GapOtherContent  = "other_content"
	GapReviewChanges = "review_changes"
	GapReviews       = "reviews"
	GapSameSecond    = "same_second"
	GapTooLarge      = "too_large"
	GapRetention     = "retention"
)

// MaxGapIDs is the most items a gap lists.
const MaxGapIDs = 20

// merge adds gaps to have, each word once: with the earliest time, and with the items of both, or none when one of them
// is about any item or they are more than MaxGapIDs.
func merge(have, gaps []Gap) []Gap {
	out := slices.Clone(have)
	for _, g := range gaps {
		i := slices.IndexFunc(out, func(h Gap) bool { return h.What == g.What })
		if i < 0 {
			if len(g.IDs) > MaxGapIDs {
				g.IDs = nil
			}
			out = append(out, g)
			continue
		}
		h := &out[i]
		if h.Time.IsZero() || !g.Time.IsZero() && g.Time.Before(h.Time) {
			h.Time = g.Time
		}
		if h.IDs = union(h.IDs, g.IDs, len(h.IDs) == 0 || len(g.IDs) == 0); len(h.IDs) > MaxGapIDs {
			h.IDs = nil
		}
		h.Kinds = union(h.Kinds, g.Kinds, false)
		if h.Days == 0 || g.Days > 0 && g.Days < h.Days {
			h.Days = g.Days
		}
	}
	if out == nil {
		out = []Gap{}
	}
	return out
}

func union(a, b []string, none bool) []string {
	if none {
		return nil
	}
	out := slices.Clone(a)
	for _, s := range b {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
