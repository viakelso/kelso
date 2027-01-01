package jobs_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/jobs"
)

// work is what a job has to do in a workspace: rows that take as long as they say, or fail, and go when they are done.
type work struct {
	rows  []string
	takes map[string]time.Duration
	fails map[string]bool
	tried []string
}

func (w *work) round(t *testing.T, r *jobs.Rows, d time.Duration) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), d)
	defer cancel()
	w.tried = nil
	return r.Each(ctx, ids.WorkspaceID("wsp"), func(_ context.Context, after string) (out []string, _ error) {
		for _, id := range w.rows {
			if id > after && len(out) < 3 {
				out = append(out, id)
			}
		}
		return out, nil
	}, func(ctx context.Context, id string) error {
		w.tried = append(w.tried, id)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(w.takes[id]):
		}
		if w.fails[id] {
			return errors.New("no")
		}
		w.rows = slices.DeleteFunc(w.rows, func(x string) bool { return x == id })
		return nil
	})
}

// More slow rows than a round has time for don't keep the one behind them: a round begins where the one before ended. Each uses only
// half of the time. What failed is told of until it is tried again.
func TestSlowRowsDontFillEveryRound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &work{takes: map[string]time.Duration{}}
		for i := range 7 {
			id := fmt.Sprint("row", i)
			w.rows, w.takes[id] = append(w.rows, id), time.Hour
		}
		w.takes["row5"] = time.Second
		var r jobs.Rows
		began := time.Now()
		err := w.round(t, &r, time.Minute)
		if took := time.Since(began); took != 30*time.Second || !slices.Equal(w.tried, []string{"row0", "row1", "row2"}) {
			t.Errorf("the first round tried %v in %v", w.tried, took)
		}
		if err == nil || !strings.Contains(err.Error(), "row0: ") || !strings.Contains(err.Error(), "the rest") {
			t.Errorf("the first round: %v", err)
		}
		err = w.round(t, &r, time.Minute)
		if !slices.Equal(w.tried, []string{"row3", "row4", "row5", "row6"}) || slices.Contains(w.rows, "row5") {
			t.Errorf("the second round tried %v", w.tried)
		}
		if err == nil || !strings.Contains(err.Error(), "row0: ") || !strings.Contains(err.Error(), "row6: ") || strings.Contains(err.Error(), "row5") {
			t.Errorf("the second round: %v", err)
		}
		clear(w.takes)
		if err := w.round(t, &r, time.Minute); err != nil || len(w.rows) != 0 {
			t.Errorf("nothing is slow any more: %v, left %v", err, w.rows)
		}
	})
}

// A round that begins in the middle goes once around and tries nothing twice. A row that is gone isn't told of any more, and a
// long list names only the first ten.
func TestARoundGoesOnceAround(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &work{takes: map[string]time.Duration{}, fails: map[string]bool{}}
		for i := range 15 {
			id := fmt.Sprintf("row%02d", i)
			w.rows, w.fails[id] = append(w.rows, id), true
		}
		w.takes["row00"], w.takes["row01"], w.takes["row02"] = time.Hour, time.Hour, time.Hour
		var r jobs.Rows
		_ = w.round(t, &r, time.Minute)
		clear(w.takes)
		err := w.round(t, &r, time.Minute)
		if len(w.tried) != 15 || w.tried[0] != "row03" || w.tried[14] != "row02" {
			t.Errorf("tried %v", w.tried)
		}
		if err == nil || !strings.Contains(err.Error(), "row09: no") || strings.Contains(err.Error(), "row10") || !strings.Contains(err.Error(), "and 5 more") {
			t.Errorf("%v", err)
		}
		w.rows = w.rows[14:]
		if err := w.round(t, &r, time.Minute); err == nil || err.Error() != "row14: no" {
			t.Errorf("those that are gone are still told of: %v", err)
		}
	})
}

// The longest that a row gets is 20 seconds, however long the round is or if it has no end.
func TestOneRowsTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &work{rows: []string{"slow"}, takes: map[string]time.Duration{"slow": time.Hour}}
		for round, want := range map[time.Duration]time.Duration{time.Hour: 20 * time.Second, time.Minute: 10 * time.Second} {
			began := time.Now()
			if err := w.round(t, new(jobs.Rows), round); err == nil || time.Since(began) != want {
				t.Errorf("in a round of %v: %v after %v, want %v", round, err, time.Since(began), want)
			}
		}
	})
}
