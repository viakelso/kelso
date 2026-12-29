package fakes

import (
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

// A deeply nested query parses and evaluates without recursion: it costs memory in proportion to its length, and
// never overflows the stack (a million nested groups used to kill the fake).
func TestGmailQueryDeepNesting(t *testing.T) {
	// A small stack makes any recursion per level overflow at this depth, so the test stays quick under -race.
	defer debug.SetMaxStack(debug.SetMaxStack(8 << 20))
	const depth = 1 << 17
	m, _ := GmailFixture(GmailPlain)
	now := ScriptEpoch
	for _, tc := range []struct {
		q    string
		want bool
	}{
		{strings.Repeat("(", depth) + "lunch", true},
		{strings.Repeat("{", depth) + "lunch" + strings.Repeat("}", depth), true},
		{strings.Repeat("-(", depth) + "lunch", true}, // an even number of negations
		{"-" + strings.Repeat("-(", depth) + "lunch", false},
		{strings.Repeat("-", depth) + "lunch", true},
		{strings.Repeat("(lunch OR ", depth) + "nothing", true},
		{strings.Repeat("(nothing ", depth) + "lunch", false},
	} {
		if got := parseGmailQuery(tc.q, now).match(m); got != tc.want {
			t.Errorf("%.20q... = %v, want %v", tc.q, got, tc.want)
		}
	}
}

// A newer_than/older_than period longer than the clock can count back reaches the earliest time, without
// overflowing a time.Duration or wrapping a date.
func TestGmailQueryLongPeriods(t *testing.T) {
	now := ScriptEpoch
	for _, v := range []string{"99999999999999999999d", "9999999999h", "9223372036854775807h", "9223372036854775807d",
		"9223372036854775807m", "9223372036854775807y"} {
		cut, ok := qperiod(now, v)
		if !ok || cut.After(now) {
			t.Errorf("qperiod(%q) = %v, %v", v, cut, ok)
		}
	}
	if cut, _ := qperiod(now, "3h"); !cut.Equal(now.Add(-3 * time.Hour)) {
		t.Errorf("3h = %v", cut)
	}
}
