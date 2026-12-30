package watch

import (
	"errors"

	"viakelso.com/kelso/broker/internal/store"
)

// FailOwed makes the next n writes of an owed gap fail; the function it returns gives how many are left (tests).
func (s *PollScheduler) FailOwed(n int) (left func() int) {
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	s.storeOwed = func(st *store.Store, id string, full int64) error {
		if n > 0 {
			n--
			return errors.New("the store refuses")
		}
		return s.c.Sources.KeepOwed(st, id, full)
	}
	return func() int {
		s.storeMu.Lock()
		defer s.storeMu.Unlock()
		return n
	}
}

// Head returns a source's head cursor value (tests).
func (s *PollScheduler) Head(id string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if src := s.srcs[id]; src != nil {
		return src.head.Value
	}
	return ""
}

// BudgetTokens returns the tokens left in the poll budget a connection's polls of a rate group draw on, refilled to
// now (its shared budget once ShareBudget named one), and its burst; false when there is none yet (tests).
func (s *PollScheduler) BudgetTokens(con, group string) (tokens, burst float64, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := budgetKey{con: con, group: group}
	if sh, ok := s.shared[con]; ok {
		k.con = "\x00" + sh
	}
	b := s.budgets[k]
	if b == nil {
		return 0, 0, false
	}
	return min(b.tokens+s.c.Clock.Now().Sub(b.last).Seconds()*b.rate, b.burst), b.burst, true
}
