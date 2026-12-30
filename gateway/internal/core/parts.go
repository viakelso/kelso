package core

import "sync"

// Parts counts memory that the workspaces of a gateway share. One workspace alone may take all of it. Once it is used up,
// each workspace that holds some has an equal part, and only one that would be over its part is refused. The zero value
// is ready for use.
type Parts struct {
	mu   sync.Mutex
	all  int64
	held map[WorkspaceID]int64
}

// Take counts n bytes for wsp, or reports that there is no room for them in limit. A workspace that holds nothing always
// gets its first bytes, however small the parts are: what the others hold must not keep it out.
func (p *Parts) Take(wsp WorkspaceID, n, limit int64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	held := p.held[wsp]
	if n > 0 && p.all+n > limit && held > 0 && held+n > limit/int64(len(p.held)) {
		return false
	}
	if n > 0 {
		if p.held == nil {
			p.held = map[WorkspaceID]int64{}
		}
		p.all += n
		p.held[wsp] += n
	}
	return true
}

// Give takes back n bytes that Take counted for wsp, and never more than it holds.
func (p *Parts) Give(wsp WorkspaceID, n int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n = min(n, p.held[wsp]); n <= 0 {
		return
	}
	p.all -= n
	if p.held[wsp] -= n; p.held[wsp] == 0 {
		delete(p.held, wsp)
	}
}

// Held is what all workspaces hold together.
func (p *Parts) Held() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.all
}
