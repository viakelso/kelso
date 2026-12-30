package tunnelhub

import (
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// What the brokers of all workspaces share: the sessions of this process, and the memory for responses on their way
// through it. A workspace alone may use all of it. Once it is used up, each workspace that uses some has an equal part,
// and only one that is over its part is refused.

// DefaultMaxSessions is the default of Config.MaxSessions.
const DefaultMaxSessions = 2048

// The default of Config.ResponseMemory is this many windows of a session (tunnelwire.Window), and at least
// minResponseMemory. A streamed file counts the same whatever the response size is, so without the floor a gateway with a
// small response size would refuse its only workspace after a few downloads at once.
const (
	defaultResponseWindows = 8
	minResponseMemory      = 320 << 20
)

// ResponseMemoryDetail is the detail of the rate_limited error a call gets when the gateway's response memory is used up
// and its workspace has its part: neither the service's limit nor the broker's (the health view leaves it out).
const ResponseMemoryDetail = "the gateway is receiving as many responses as it has memory for"

// streamMemory is the most one streamed execution buffers (credit.go).
const streamMemory = InitialWindow + CreditStep

// memory counts the responses being received and those not yet passed on, by workspace.
//
// The size of an answer is known only when the call has run. So there are two bounds: past most, a workspace over its
// part gets no new call through, which is refused before it is sent; past twice most, its answers are given up too, and
// that can lose the outcome of a write. So that no small answer is, a call counts one before it is sent.
type memory struct {
	most uint64

	mu   sync.Mutex
	all  uint64
	held map[core.WorkspaceID]uint64
}

func newMemory(most uint64) *memory {
	return &memory{most: most, held: map[core.WorkspaceID]uint64{}}
}

// admit counts n bytes for a new call of wsp, or refuses it while the memory is used up and wsp has its part.
func (m *memory) admit(wsp core.WorkspaceID, n uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.all >= m.most && m.held[wsp] > 0 && m.held[wsp] >= m.most/uint64(len(m.held)) {
		return &kelso.Error{Code: problem.RateLimited, Detail: ResponseMemoryDetail, RetryAfter: time.Second}
	}
	m.add(wsp, n)
	return nil
}

// take counts the n bytes of an answer that has begun instead of the had its call counted, or reports that there is no room
// for them. There always is for an answer no larger than what its call counted, and for the one answer of a workspace that
// holds nothing else, however small the parts are.
func (m *memory) take(wsp core.WorkspaceID, had, n uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	rest := m.held[wsp] - had
	if n > had && m.all-had+n > 2*m.most && rest > 0 && rest+n > 2*m.most/uint64(len(m.held)) {
		return false
	}
	m.drop(wsp, had)
	m.add(wsp, n)
	return true
}

func (m *memory) add(wsp core.WorkspaceID, n uint64) {
	if n > 0 {
		m.all += n
		m.held[wsp] += n
	}
}

func (m *memory) give(wsp core.WorkspaceID, n uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.drop(wsp, n)
}

func (m *memory) drop(wsp core.WorkspaceID, n uint64) {
	m.all -= n
	if m.held[wsp] -= n; m.held[wsp] == 0 {
		delete(m.held, wsp)
	}
}

func responseMemory(maxResponse uint64) uint64 {
	return max(defaultResponseWindows*tunnelwire.Window(maxResponse), minResponseMemory)
}

// hasRoom reports whether a session of key would find a place now.
func (h *Hub) hasRoom(key sessionKey) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sessions[key] != nil {
		return true
	}
	_, ok := h.makeRoom(key.wsp)
	return ok
}

// makeRoom finds room for one more session of wsp, with h.mu held: the session to end for it (nil: none need end), and
// whether there is room. When the sessions are used up, the workspace with the most gives one up, the one with the least
// in flight, unless wsp would then have as many: brokers that come back again and again don't push each other out.
func (h *Hub) makeRoom(wsp core.WorkspaceID) (*session, bool) {
	if len(h.sessions) < h.cfg.MaxSessions {
		return nil, true
	}
	count := map[core.WorkspaceID]int{}
	most := wsp
	for k := range h.sessions {
		if count[k.wsp]++; count[k.wsp] > count[most] {
			most = k.wsp
		}
	}
	if count[most] <= count[wsp]+1 {
		return nil, false
	}
	var out *session
	least := 0
	for k, s := range h.sessions {
		if k.wsp != most {
			continue
		}
		if n := s.inflight() + s.streams.len(); out == nil || n < least {
			out, least = s, n
		}
	}
	return out, true
}
