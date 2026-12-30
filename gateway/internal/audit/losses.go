package audit

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// EventEntriesLost (AuditSystem) says that entries of this log could not be written: lost, how many by kind, and from
// and to, the times between which. The chain is valid without them, so nothing else in the log shows it. The counts are
// kept in memory until this entry is written: a gateway that stops before that forgets them.
const EventEntriesLost = "audit.entries_lost"

// When Log.Round records losses: once none was added for lossQuiet, so one stall makes one entry, but at the latest
// lossMax after the first. A failed attempt is repeated after lossRetry, and takes at most lossTimeout.
const (
	lossQuiet   = 2 * time.Second
	lossMax     = time.Minute
	lossRetry   = 10 * time.Second
	lossTimeout = 5 * time.Second
)

// loss is what a workspace's log lacks and doesn't say yet.
type loss struct {
	counts   map[core.AuditKind]int64
	from, to time.Time
	next     time.Time // the earliest next attempt to record it
}

func (l *loss) total() (n int64) {
	for _, c := range l.counts {
		n += c
	}
	return n
}

// losses counts lost entries. The zero value is ready.
type losses struct {
	mu    sync.Mutex
	all   int64 // since the process started
	byWsp map[core.WorkspaceID]*loss
}

func (s *losses) add(wsp core.WorkspaceID, kind core.AuditKind, from, to time.Time) (all int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.all++
	if s.byWsp == nil {
		s.byWsp = map[core.WorkspaceID]*loss{}
	}
	l := s.byWsp[wsp]
	if l == nil {
		l = &loss{counts: map[core.AuditKind]int64{}, from: from}
		s.byWsp[wsp] = l
	}
	l.counts[kind]++
	if from.Before(l.from) {
		l.from = from
	}
	if to.After(l.to) {
		l.to = to
	}
	return s.all
}

// due returns a copy of what is to be recorded now, or nil, and takes the attempt.
func (s *losses) due(wsp core.WorkspaceID, now time.Time) *loss {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.byWsp[wsp]
	if l == nil || now.Before(l.next) || now.Sub(l.to) < lossQuiet && now.Sub(l.from) < lossMax {
		return nil
	}
	l.next = now.Add(lossRetry)
	return &loss{counts: maps.Clone(l.counts), from: l.from, to: l.to}
}

// recorded takes away what an entry now says; what was lost since stays.
func (s *losses) recorded(wsp core.WorkspaceID, done *loss) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.byWsp[wsp]
	for k, n := range done.counts {
		if l.counts[k] -= n; l.counts[k] == 0 {
			delete(l.counts, k)
		}
	}
	if len(l.counts) == 0 {
		delete(s.byWsp, wsp)
		return
	}
	l.from, l.next = done.to, time.Time{}
}

// wait returns how long until due has something to record of wsp, 0 when nothing is lost.
func (s *losses) wait(wsp core.WorkspaceID, now time.Time) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.byWsp[wsp]
	if l == nil {
		return 0
	}
	at := l.to.Add(lossQuiet)
	if last := l.from.Add(lossMax); last.Before(at) {
		at = last
	}
	if l.next.After(at) {
		at = l.next
	}
	return max(at.Sub(now), time.Millisecond)
}

func (s *losses) pending(wsp core.WorkspaceID) (n, all int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.byWsp[wsp]; l != nil {
		n = l.total()
	}
	return n, s.all
}

// recordLosses appends EventEntriesLost when entries of wsp were lost and it is time to say so.
func (l *Log) recordLosses(ctx context.Context, wsp core.WorkspaceID) error {
	lost := l.detached.losses.due(wsp, time.Now())
	if lost == nil {
		return nil
	}
	counts := map[string]any{}
	kinds := make([]string, 0, len(lost.counts))
	for k, n := range lost.counts {
		counts[string(k)] = n
		kinds = append(kinds, fmt.Sprintf("%s %d", k, n))
	}
	slices.Sort(kinds)
	ctx, cancel := context.WithTimeout(ctx, lossTimeout)
	defer cancel()
	if err := l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		return l.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditSystem, Event: EventEntriesLost, Time: l.now(),
			Fields: map[string]any{"summary": "Audit entries lost: " + strings.Join(kinds, ", "), "lost": counts,
				"from": lost.from.UTC().Format(time.RFC3339Nano), "to": lost.to.UTC().Format(time.RFC3339Nano)}})
	}); err != nil {
		return fmt.Errorf("audit: record %d lost entries: %w", lost.total(), err)
	}
	l.detached.losses.recorded(wsp, lost)
	return nil
}

// LossHealth is the readiness check audit_losses: an error, without content, while entries of wsp's log were lost and
// the log doesn't say so yet.
func (l *Log) LossHealth(wsp core.WorkspaceID) func(context.Context) error {
	return func(context.Context) error {
		if n, all := l.detached.losses.pending(wsp); n > 0 {
			return fmt.Errorf("%d audit entries were lost and the log doesn't say so yet (%d lost since the start)", n, all)
		}
		return nil
	}
}
