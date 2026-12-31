package tunnelhub

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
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

// A step that took long makes the next look overdue. What the pool said meanwhile waits for that look: the pool may be revoked. And
// it is heard after it, however many slow steps are due.
func TestALookComesBeforeWhatWaits(t *testing.T) {
	const recheck = 50 * time.Millisecond
	for range 10 { // a choice between two that are ready is random
		var did []string
		l := newPoolLink(t.Context(), &Hub{cfg: Config{AskAgain: time.Hour, Recheck: recheck, RecheckLimit: time.Hour}}, peer{}, 1, "")
		for _, wsp := range []string{"wsp_a", "wsp_b", "wsp_c"} {
			l.later(wsp, 0, func(context.Context) error {
				did = append(did, "step")
				time.Sleep(recheck + 10*time.Millisecond)
				return nil
			})
			s := l.again[wsp]
			s.at = time.Now().Add(-time.Minute)
			l.again[wsp] = s
		}
		in := make(chan *brokerv1.PoolFrame, 1)
		in <- &brokerv1.PoolFrame{}
		l.handle(in, func() error { did = append(did, "look"); return nil }, func(*brokerv1.PoolFrame) { did = append(did, "frame"); l.end(nil) })
		got := strings.Join(did, " ")
		if strings.Contains(got, "step frame") || strings.Contains(got, "step step") || !strings.HasPrefix(got, "look step look") || len(l.again) == 0 {
			t.Fatalf("did %s, %d steps left; want a look after each step, and the frame before the last step", got, len(l.again))
		}
	}
}
