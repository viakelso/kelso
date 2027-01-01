package jobs

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

const (
	rowTime  = 20 * time.Second // the longest one row may take
	maxNamed = 10               // rows that one error names
)

// Rows goes through the rows that a part of a job has to deal with, so that none keeps the others. One that fails is passed over.
// One that is slow, or locked by somebody else, gets a sixth of the time the round has left, at most rowTime. Each uses up to half
// of that time, so what comes after it in the round has its turn too, and the next round goes on behind the last row tried. That
// place is only kept in memory: after a restart it begins at the front. The zero value is ready.
type Rows struct {
	mu     sync.Mutex
	places map[ids.WorkspaceID]place
}

// place is where a round ended.
type place struct {
	after  string           // the last row tried, "" when all were
	failed map[string]error // those that failed the last time they were tried
}

// Each calls do for every row of page, which returns the next ids behind after, in an order that stays the same, or none. Its error names the
// rows that failed, also in an earlier round, until they are tried again or are gone.
func (r *Rows) Each(ctx context.Context, wsp ids.WorkspaceID, page func(ctx context.Context, after string) ([]string, error),
	do func(ctx context.Context, id string) error) error {
	r.mu.Lock()
	p := r.places[wsp]
	delete(r.places, wsp) // a round beside this one begins at the front
	r.mu.Unlock()
	if p.failed == nil {
		p.failed = map[string]error{}
	}
	end, each := time.Time{}, rowTime
	if d, ok := ctx.Deadline(); ok {
		left := time.Until(d)
		end, each = time.Now().Add(left/2), RowTime(ctx)
	}
	all, err := p.round(ctx, end, each, page, do)
	if all {
		p.after = ""
	}
	if p.after != "" || len(p.failed) > 0 {
		r.mu.Lock()
		if r.places == nil {
			r.places = map[ids.WorkspaceID]place{}
		}
		r.places[wsp] = p
		r.mu.Unlock()
	}
	return errors.Join(p.failures(), err)
}

// RowTime is how long a job may wait for one row now: a sixth of the time that ctx has left, at most rowTime.
func RowTime(ctx context.Context) time.Duration {
	if d, ok := ctx.Deadline(); ok {
		return min(rowTime, time.Until(d)/6)
	}
	return rowTime
}

// round reports whether every row was tried.
func (p *place) round(ctx context.Context, end time.Time, each time.Duration, page func(context.Context, string) ([]string, error),
	do func(context.Context, string) error) (bool, error) {
	tried := map[string]bool{}
	gone := func() {
		maps.DeleteFunc(p.failed, func(id string, _ error) bool { return !tried[id] })
	}
	for front := p.after == ""; ; {
		next, err := page(ctx, p.after)
		if err != nil {
			return false, err
		}
		if len(next) == 0 {
			if front {
				gone()
				return true, nil
			}
			front, p.after = true, ""
			continue
		}
		for _, id := range next {
			if tried[id] { // once around
				gone()
				return true, nil
			}
			if err := ctx.Err(); err != nil {
				return false, err
			}
			if !end.IsZero() && !time.Now().Before(end) {
				return false, errors.New("the time for these rows was over: the next round goes on with the rest")
			}
			p.after, tried[id] = id, true
			delete(p.failed, id)
			part, cancel := context.WithTimeout(ctx, each)
			err := do(part, id)
			cancel()
			if err != nil && ctx.Err() == nil {
				p.failed[id] = fmt.Errorf("%s: %w", id, err)
			}
		}
	}
}

func (p *place) failures() error {
	var errs []error
	for _, id := range slices.Sorted(maps.Keys(p.failed)) {
		if len(errs) == maxNamed {
			errs = append(errs, fmt.Errorf("and %d more", len(p.failed)-maxNamed))
			break
		}
		errs = append(errs, p.failed[id])
	}
	return errors.Join(errs...)
}
