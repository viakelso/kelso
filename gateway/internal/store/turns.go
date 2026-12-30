package store

import (
	"context"
	"slices"
	"sync"
)

// turns hands out the pool's connections. While one is free, whoever asks gets it, so a workspace alone may use them
// all. When none is, a connection that comes back goes to the waiting workspace that holds the fewest, and among equals
// to the one that has waited longest for its turn. pgxpool alone serves callers in the order they came, so one
// workspace with a long line would hold up all the others.
type turns struct {
	mu    sync.Mutex
	free  int
	held  map[string]int
	lines map[string][]chan struct{}
	order []string // the workspaces with a line, the next among equals first
}

func newTurns(n int32) *turns {
	return &turns{free: int(n), held: map[string]int{}, lines: map[string][]chan struct{}{}}
}

// take waits for a turn of wsp ("" for what belongs to no workspace) until ctx ends. Each turn is given back once.
func (t *turns) take(ctx context.Context, wsp string) error {
	t.mu.Lock()
	if t.free > 0 { // then nobody waits
		t.free--
		t.held[wsp]++
		t.mu.Unlock()
		return nil
	}
	turn := make(chan struct{})
	if len(t.lines[wsp]) == 0 {
		t.order = append(t.order, wsp)
	}
	t.lines[wsp] = append(t.lines[wsp], turn)
	t.mu.Unlock()
	select {
	case <-turn:
		return nil
	case <-ctx.Done():
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if i := slices.Index(t.lines[wsp], turn); i >= 0 {
		t.leave(wsp, i)
		return ctx.Err()
	}
	t.giveLocked(wsp) // it came at the same moment
	return ctx.Err()
}

func (t *turns) give(wsp string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.giveLocked(wsp)
}

func (t *turns) giveLocked(wsp string) {
	if t.held[wsp]--; t.held[wsp] == 0 {
		delete(t.held, wsp)
	}
	if len(t.order) == 0 {
		t.free++
		return
	}
	next := t.order[0]
	for _, w := range t.order[1:] {
		if t.held[w] < t.held[next] {
			next = w
		}
	}
	turn := t.lines[next][0]
	t.leave(next, 0)
	if i := slices.Index(t.order, next); i >= 0 {
		t.order = append(slices.Delete(t.order, i, i+1), next)
	}
	t.held[next]++
	close(turn)
}

// leave takes place i out of the line of wsp.
func (t *turns) leave(wsp string, i int) {
	if t.lines[wsp] = slices.Delete(t.lines[wsp], i, i+1); len(t.lines[wsp]) > 0 {
		return
	}
	delete(t.lines, wsp)
	t.order = slices.DeleteFunc(t.order, func(w string) bool { return w == wsp })
}
