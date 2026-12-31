package pool

import (
	"context"
	"time"
)

// A list has up to poolwire.MaxList and takes several times that while a store reads, checks and sends it. After the pool
// connected every store has one, so only a few have theirs in hand at a time.

const (
	// MaxLists is how many stores work on a list at once.
	MaxLists = 8
	// turnFor is how long a store may keep a turn while it waits for its own disk: one that hangs mustn't hold up others.
	turnFor = 10 * time.Second
)

// turn is a store's permission to work on a list.
type turn struct {
	end  func()      // gives it back. It can be repeated
	late *time.Timer // gives it back when the store hangs
}

// keep is for the time when the store waits for the gateway, not for its disk: then the others would only wait too.
func (t turn) keep() { t.late.Stop() }

// takeTurn waits for a turn. It is false when ctx ended first.
func (p *Pool) takeTurn(ctx context.Context) (turn, bool) {
	select {
	case p.turns <- struct{}{}:
	case <-ctx.Done():
		return turn{}, false
	}
	given := make(chan struct{}, 1)
	given <- struct{}{}
	end := func() {
		select {
		case <-given:
			<-p.turns
		default:
		}
	}
	return turn{end: end, late: time.AfterFunc(p.turnFor, end)}, true
}
