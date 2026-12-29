package fakes

import (
	"context"
	"sync"

	"viakelso.com/kelso/gateway/internal/core"
)

var _ core.WebSessions = (*WebSessions)(nil)

// WebSessions holds web session states by workspace and id (core.WebSessions).
type WebSessions struct {
	mu       sync.Mutex
	sessions map[core.WorkspaceID]map[string]core.WebSessionState
}

// Set stores the state of session id in wsp.
func (w *WebSessions) Set(wsp core.WorkspaceID, id string, st core.WebSessionState) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.sessions == nil {
		w.sessions = map[core.WorkspaceID]map[string]core.WebSessionState{}
	}
	if w.sessions[wsp] == nil {
		w.sessions[wsp] = map[string]core.WebSessionState{}
	}
	w.sessions[wsp][id] = st
}

// End marks session id in wsp ended (signed out or revoked).
func (w *WebSessions) End(wsp core.WorkspaceID, id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if st, ok := w.sessions[wsp][id]; ok {
		st.Ended = true
		w.sessions[wsp][id] = st
	}
}

// WebSession implements core.WebSessions.
func (w *WebSessions) WebSession(_ context.Context, wsp core.WorkspaceID, id string) (core.WebSessionState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	st, ok := w.sessions[wsp][id]
	if !ok {
		return core.WebSessionState{}, notFound()
	}
	return st, nil
}

// EndUser marks every session of user in wsp ended (the user signed out everywhere or was recovered).
func (w *WebSessions) EndUser(wsp core.WorkspaceID, user core.UserID) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for id, st := range w.sessions[wsp] {
		if st.User == user {
			st.Ended = true
			w.sessions[wsp][id] = st
		}
	}
}
