package ceiling

import (
	"fmt"
	"time"
)

const (
	// starvedAfter is how long background requests go on being refused, after the wait the first of them was told, before
	// a refusal says so. Until then the wait alone is the answer: a bucket may be empty for a moment.
	starvedAfter = time.Minute
	// starvedGap is how long after the wait it was told a refused reader may take to ask again. A later one begins anew.
	// Whoever waits longest asks least often, so it is long.
	starvedGap = 2 * time.Hour
)

// starved remembers since when no background request of a connection has got through although one kept asking. The zero
// value: none waits.
type starved struct {
	since time.Time // the first refusal
	due   time.Time // when that one was told to ask again
	until time.Time // asked for again after this, it begins anew
}

// BackgroundRefused notes that a background request of connection con found no room, in the connection's limit or in its
// rate group, and was told to wait. Once that has gone on for long, it returns a sentence that says so; "" before.
func (l *Limiter) BackgroundRefused(con string, wait time.Duration) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	cs := l.conns[con]
	if cs == nil {
		return ""
	}
	now, s := l.now(), &cs.starved
	if s.since.IsZero() || now.After(s.until) {
		s.since, s.due = now, now.Add(wait)
	}
	s.until = now.Add(wait + starvedGap)
	if now.Before(s.due.Add(starvedAfter)) {
		return ""
	}
	// Not why: it may be other requests, or the wait of another limit than the first one. Who else uses a shared limit isn't
	// this caller's to know.
	return fmt.Sprintf("no background read of this connection has got through since one was refused %d min ago",
		int(now.Sub(s.since)/time.Minute))
}

// BackgroundPassed notes that a background request of connection con found room.
func (l *Limiter) BackgroundPassed(con string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if cs := l.conns[con]; cs != nil {
		cs.starved = starved{}
	}
}
