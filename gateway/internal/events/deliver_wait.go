package events

import (
	"sync"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// waitKey names one subscription's waiters, or, with the id of a token family, a web session or a user in sub, the
// streams opened with it. The ids' prefixes keep them apart.
type waitKey struct {
	wsp core.WorkspaceID
	sub core.SubscriptionID
}

// waitHub wakes the long-polls and streams of a subscription. Waiters hold no database connection: they block on a
// channel that the listener (Queue.Run) or this instance's own commits close.
type waitHub struct {
	mu      sync.Mutex
	entries map[waitKey]*waitEntry
	streams map[waitKey]int // streams open in this instance
}

type waitEntry struct {
	ch   chan struct{}
	refs int
}

func newWaitHub() *waitHub {
	return &waitHub{entries: map[waitKey]*waitEntry{}, streams: map[waitKey]int{}}
}

// waiter is one registered waiter; c returns the channel to wait on next, done unregisters it.
type waiter struct {
	h *waitHub
	k waitKey
}

// watch registers a waiter of a subscription. Take c before reading the queue, so a wake between the read and the
// wait is not lost.
func (h *waitHub) watch(wsp core.WorkspaceID, sub core.SubscriptionID) *waiter {
	k := waitKey{wsp, sub}
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.entries[k]
	if e == nil {
		e = &waitEntry{ch: make(chan struct{})}
		h.entries[k] = e
	}
	e.refs++
	return &waiter{h: h, k: k}
}

func (w *waiter) c() <-chan struct{} {
	w.h.mu.Lock()
	defer w.h.mu.Unlock()
	return w.h.entries[w.k].ch
}

func (w *waiter) done() {
	w.h.mu.Lock()
	defer w.h.mu.Unlock()
	e := w.h.entries[w.k]
	if e.refs--; e.refs == 0 {
		delete(w.h.entries, w.k)
	}
}

// wake wakes every waiter of a subscription.
func (h *waitHub) wake(wsp core.WorkspaceID, sub core.SubscriptionID) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if e := h.entries[waitKey{wsp, sub}]; e != nil {
		close(e.ch)
		e.ch = make(chan struct{})
	}
}

// wakeAll wakes every waiter (the listener reconnected; notifications may have been lost).
func (h *waitHub) wakeAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, e := range h.entries {
		close(e.ch)
		e.ch = make(chan struct{})
	}
}

func (h *waitHub) streamOpened(wsp core.WorkspaceID, sub core.SubscriptionID) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.streams[waitKey{wsp, sub}]++
}

func (h *waitHub) streamClosed(wsp core.WorkspaceID, sub core.SubscriptionID) {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := waitKey{wsp, sub}
	if h.streams[k]--; h.streams[k] <= 0 {
		delete(h.streams, k)
	}
}

// streaming reports whether this instance holds a stream of the subscription.
func (h *waitHub) streaming(wsp core.WorkspaceID, sub core.SubscriptionID) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.streams[waitKey{wsp, sub}] > 0
}

// acquirePoll takes a long-poll slot of p's owner and workspace; release gives it back.
func (s *Queue) acquirePoll(p core.Principal) (release func(), err error) {
	o := core.OwnerOf(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.polls[o] >= s.lim.LongPollsPerOwner || s.pollsWsp[p.Workspace] >= s.lim.LongPollsPerWorkspace {
		return nil, kelso.New(problem.LimitExceeded, problem.LimitLongPolls)
	}
	s.polls[o]++
	s.pollsWsp[p.Workspace]++
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.polls[o]--; s.polls[o] <= 0 {
				delete(s.polls, o)
			}
			if s.pollsWsp[p.Workspace]--; s.pollsWsp[p.Workspace] <= 0 {
				delete(s.pollsWsp, p.Workspace)
			}
		})
	}, nil
}

// acquireStream takes an SSE stream slot of p's owner.
func (s *Queue) acquireStream(p core.Principal) (release func(), err error) {
	o := core.OwnerOf(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streams[o] >= s.lim.StreamsPerOwner {
		return nil, kelso.New(problem.LimitExceeded, problem.LimitStreams)
	}
	s.streams[o]++
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.streams[o]--; s.streams[o] <= 0 {
				delete(s.streams, o)
			}
		})
	}, nil
}
