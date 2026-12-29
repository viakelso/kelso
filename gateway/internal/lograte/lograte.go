// Package lograte keeps a log line that an outsider can cause from filling the log.
package lograte

import (
	"sync"
	"time"
)

// Gate lets one event through per period. The zero value is ready; it is safe for concurrent use.
type Gate struct {
	mu   sync.Mutex
	next time.Time
}

// Allow reports whether an event at now goes through: the first one, and then one per every.
func (g *Gate) Allow(now time.Time, every time.Duration) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if now.Before(g.next) {
		return false
	}
	g.next = now.Add(every)
	return true
}
