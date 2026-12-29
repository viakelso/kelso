package manifest

import (
	"strconv"
	"strings"
	"time"
)

// MaxResetHint caps how far ahead ResetHint puts a reset.
const MaxResetHint = 24 * time.Hour

// ResetHint reads an X-RateLimit-*-Reset value (23 Provider hints) as the time the limit resets. Services differ in
// the unit: epoch seconds (GitHub), epoch milliseconds (Linear's X-RateLimit-Requests-Reset and
// X-RateLimit-Complexity-Reset), or seconds from now. A value of at least 1e11 is epoch milliseconds (as seconds it
// would lie after the year 5000), one of at least 1e9 epoch seconds, and a smaller one seconds from now. A value
// that is not a non-negative integer is no hint. The time is never before now and never more than MaxResetHint
// after it (the kit's cap for Retry-After), so a hostile or broken value can't park a source for good; callers
// still clamp to their own backoff limit (23: max_s × 4).
func ResetHint(v string, now time.Time) (time.Time, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n < 0 {
		return time.Time{}, false
	}
	var t time.Time
	switch {
	case n >= 1e11:
		t = time.UnixMilli(n)
	case n >= 1e9:
		t = time.Unix(n, 0)
	default:
		t = now.Add(time.Duration(n) * time.Second)
	}
	if t.Before(now) {
		t = now
	}
	if limit := now.Add(MaxResetHint); t.After(limit) {
		t = limit
	}
	return t, true
}

// HintKind is what a provider hint header says (23 Provider hints), from its name: a manifest's watch hints are
// header names, and the name decides how the broker reads the value (every hint used to be read
// as seconds to wait, so GitLab's RateLimit-Remaining: 1999 parked a source for half an hour).
type HintKind int

const (
	// HintSeconds is seconds to wait before the next poll (X-Poll-Interval, Retry-After, a service's own).
	HintSeconds HintKind = iota
	// HintRemaining is the requests left in the window (…-Remaining): no wait of its own; it gates its reset.
	HintRemaining
	// HintReset is when the window resets (…-Reset, read by ResetHint): a wait only while its …-Remaining is 0.
	HintReset
	// HintLimit is the window's size (…-Limit): no wait.
	HintLimit
)

// hintSuffixes are the name suffixes of the counted kinds.
var hintSuffixes = []struct {
	suffix string
	kind   HintKind
}{{"-remaining", HintRemaining}, {"-reset", HintReset}, {"-limit", HintLimit}}

// HintKindOf returns the kind of a hint header and the name's prefix before its kind's suffix ("RateLimit" for
// RateLimit-Reset; the whole name for HintSeconds). A reset pairs with the …-Remaining of the same prefix.
// Matching ignores case, as header names do.
func HintKindOf(name string) (HintKind, string) {
	l := strings.ToLower(name)
	for _, s := range hintSuffixes {
		if strings.HasSuffix(l, s.suffix) && len(l) > len(s.suffix) {
			return s.kind, name[:len(name)-len(s.suffix)]
		}
	}
	return HintSeconds, name
}
