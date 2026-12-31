package tunnelhub

import (
	"context"
	"slices"
	"testing"
	"time"
)

// A step can take poolStepTime. Whether the pool may go on is looked at between two of them, however many are due.
func TestOneDueStepBetweenTwoLooks(t *testing.T) {
	var ran []string
	l := newPoolLink(t.Context(), &Hub{cfg: Config{AskAgain: time.Hour}}, peer{}, 1, "")
	defer l.end(nil)
	for i, wsp := range []string{"wsp_a", "wsp_b", "wsp_c"} {
		l.later(wsp, 0, func(context.Context) error { ran = append(ran, wsp); return nil })
		s := l.again[wsp]
		s.at = time.Now().Add(-time.Duration(i+1) * time.Minute) // the last one waits longest
		l.again[wsp] = s
	}
	for _, want := range [][]string{{"wsp_c"}, {"wsp_c", "wsp_b"}, {"wsp_c", "wsp_b", "wsp_a"}, {"wsp_c", "wsp_b", "wsp_a"}} {
		if l.retry(); !slices.Equal(ran, want) {
			t.Fatalf("done: %v, want %v", ran, want)
		}
	}
}
