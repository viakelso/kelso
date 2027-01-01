package ceiling

import (
	"math"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/manifest"
)

// NewPoolGroups coordinates app budgets within one pool process. Other processes count independently.
func NewPoolGroups() *Groups {
	g := NewGroups()
	g.pool = true
	g.providers = make(map[string]*manifest.Manifest)
	g.appCon = make(map[string]bool)
	g.turns = make(map[poolTurnKey][]poolTurn)
	g.callRun = make(map[groupKey]int)
	g.cooldown = make(map[groupKey]time.Time)
	return g
}

// ForStore keeps connection identities local while sharing the pool's app buckets.
func (g *Groups) ForStore(store string) *Groups { return &Groups{parent: g, store: store} }
func (g *Groups) scope(con string) (*Groups, string) {
	if g.parent == nil {
		return g, con
	}
	return g.parent, g.store + "\x00" + con
}

type poolTurnKey struct {
	groupKey
	class string
}
type poolTurn struct {
	store string
	until time.Time
}

// One pending turn per store/class contains no request or content. Callers retry; no request queue grows here.
func (g *Groups) poolWait(con, group, class string, b *groupBucket, cost float64, now time.Time, ready bool) time.Duration {
	if !g.pool || !g.appCon[con] || b == nil {
		return 0
	}
	key := groupKey{con: sharedCon(g.shared[con]), group: group}
	if wait := g.cooldown[key].Sub(now); wait > 0 {
		return wait
	}
	if !ready {
		g.poolYield(con, group, class)
		return 0
	}
	store, _, _ := strings.Cut(con, "\x00")
	tk := poolTurnKey{key, class}
	q := g.turns[tk]
	grace := max(b.waitFor(cost), time.Duration(math.Ceil(cost/b.rate*1e3))*time.Millisecond) + claimGrace
	next := q[:0]
	found := false
	for _, t := range q {
		if !t.until.After(now) {
			continue
		}
		if t.store == store {
			t.until = now.Add(grace)
			found = true
		}
		next = append(next, t)
	}
	// Waiting stores get a refill turn before a busy store can take another one.
	if !found {
		next = append(next, poolTurn{store, now.Add(grace)})
	}
	g.turns[tk] = next
	if next[0].store != store {
		return max(b.waitFor(cost), time.Duration(math.Ceil(cost/b.rate*1e3))*time.Millisecond)
	}
	polls := g.poolPending(key, "urgent", now) || g.poolPending(key, "poll", now)
	calls := g.poolPending(key, "call", now)
	if !polls {
		delete(g.callRun, key)
	}
	wait := max(b.waitFor(cost), time.Duration(math.Ceil(cost/b.rate*1e3))*time.Millisecond)
	if class == "call" {
		if polls && g.callRun[key] >= 3 {
			return wait
		}
		b.claim, b.want = 0, 0
		return b.waitFor(cost)
	}
	if calls && (class == "background" || g.callRun[key] < 3) ||
		class == "poll" && g.poolPending(key, "urgent", now) || class == "background" && polls {
		return wait
	}
	return 0
}

// Expired heads must not reserve a class share after its callers have stopped retrying.
func (g *Groups) poolPending(key groupKey, class string, now time.Time) bool {
	tk := poolTurnKey{key, class}
	q := g.turns[tk]
	for len(q) > 0 && !q[0].until.After(now) {
		q = q[1:]
	}
	if len(q) == 0 {
		delete(g.turns, tk)
		return false
	}
	g.turns[tk] = q
	return true
}

func (g *Groups) poolServed(con, group, class string) {
	if !g.pool || !g.appCon[con] || g.shared[con] == "" {
		return
	}
	key := poolTurnKey{groupKey{sharedCon(g.shared[con]), group}, class}
	if class == "call" && (len(g.turns[poolTurnKey{key.groupKey, "urgent"}]) > 0 || len(g.turns[poolTurnKey{key.groupKey, "poll"}]) > 0) {
		g.callRun[key.groupKey] = min(g.callRun[key.groupKey]+1, 3)
	} else if class != "background" {
		delete(g.callRun, key.groupKey)
	}
	store, _, _ := strings.Cut(con, "\x00")
	q := g.turns[key]
	if len(q) > 0 && q[0].store == store {
		q = q[1:]
	}
	if len(q) == 0 {
		delete(g.turns, key)
	} else {
		g.turns[key] = q
	}
}

// Cooldown applies a provider's wait to every store using the same app/workspace/method budget.
func (g *Groups) Cooldown(con, group string, until time.Time) {
	g, con = g.scope(con)
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.pool || !g.appCon[con] || g.shared[con] == "" {
		return
	}
	key := groupKey{sharedCon(g.shared[con]), group}
	if until.After(g.cooldown[key]) {
		g.cooldown[key] = until
	}
}

// SharedApp distinguishes app-wide provider limits from account limits local to a store.
func (g *Groups) SharedApp(con string, app bool) {
	g, con = g.scope(con)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pool {
		g.appCon[con] = app
	}
}

// Pooled reports whether provider budgets are shared across stores.
func (g *Groups) Pooled() bool { return g.pool || g.parent != nil }

// Provider preserves the published provider rate independently of a store's narrower ceiling.
func (g *Groups) Provider(con string, m *manifest.Manifest) {
	if !g.Pooled() {
		return
	}
	g, con = g.scope(con)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.providers[con] = m
}

// ForgetStore drops scheduling turns and connection metadata when a store closes. Provider bucket debt and waits stay.
func (g *Groups) ForgetStore() {
	if g.parent == nil {
		return
	}
	root, store := g.parent, g.store
	root.mu.Lock()
	defer root.mu.Unlock()
	prefix := store + "\x00"
	for con := range root.shared {
		if strings.HasPrefix(con, prefix) {
			delete(root.shared, con)
		}
	}
	for con := range root.places {
		if strings.HasPrefix(con, prefix) {
			delete(root.places, con)
		}
	}
	for con := range root.appCon {
		if strings.HasPrefix(con, prefix) {
			delete(root.appCon, con)
		}
	}
	for con := range root.providers {
		if strings.HasPrefix(con, prefix) {
			delete(root.providers, con)
		}
	}
	// Own buckets go with their metadata: carrying them into an already charged shared bucket would count twice.
	for key := range root.buckets {
		if strings.HasPrefix(key.con, prefix) {
			delete(root.buckets, key)
		}
	}
	for key, q := range root.turns {
		keep := q[:0]
		for _, turn := range q {
			if turn.store != store {
				keep = append(keep, turn)
			}
		}
		if len(keep) == 0 {
			delete(root.turns, key)
		} else {
			root.turns[key] = keep
		}
	}
}

// A request its own connection cannot run must not keep the other stores behind its turn.
func (g *Groups) poolYield(con, group, class string) {
	if !g.pool || !g.appCon[con] {
		return
	}
	key := poolTurnKey{groupKey{sharedCon(g.shared[con]), group}, class}
	if class == "call" && (len(g.turns[poolTurnKey{key.groupKey, "urgent"}]) > 0 || len(g.turns[poolTurnKey{key.groupKey, "poll"}]) > 0) {
		g.callRun[key.groupKey] = min(g.callRun[key.groupKey]+1, 3)
	} else if class != "background" {
		delete(g.callRun, key.groupKey)
	}
	store, _, _ := strings.Cut(con, "\x00")
	q := g.turns[key]
	keep := q[:0]
	for _, turn := range q {
		if turn.store != store {
			keep = append(keep, turn)
		}
	}
	if len(keep) == 0 {
		delete(g.turns, key)
	} else {
		g.turns[key] = keep
	}
}
