package tokens

import (
	"context"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// DefaultRefreshGrace is how long the refresh token just rotated stays redeemable by its own client and DPoP key
// for the same answer (OAuth 2.0 Security BCP, RFC 9700 §4.14.2: a client that lost the response to a network
// failure retries). Beyond it, or for anyone else, its use is reuse and ends the family.
const DefaultRefreshGrace = 30 * time.Second

// graceWait bounds how long a retry waits for the answer of the request that rotated the token (it raced it).
const graceWait = 5 * time.Second

// maxGraceEntries bounds the answers kept; beyond it a rotation keeps none (its retries count as reuse).
const maxGraceEntries = 10_000

// refreshGrace keeps, per instance and for the grace window, the answer of each DPoP-bound rotation: the token
// pair it issued and the successor refresh token's id. Only this instance's rotations are known: a retry that
// reaches another instance is treated as reuse, as without the grace.
type refreshGrace struct {
	mu      sync.Mutex
	entries map[graceKey]*graceEntry
}

type graceKey struct {
	wsp ids.WorkspaceID
	id  string // the rotated refresh token's id
}

type graceEntry struct {
	at        time.Time
	successor string        // the new refresh token's id
	done      chan struct{} // closed when res is settled
	res       *core.TokenResult
}

func newRefreshGrace() *refreshGrace { return &refreshGrace{entries: map[graceKey]*graceEntry{}} }

// begin registers the rotation of id at now, before its transaction commits, so a racing retry that sees the
// token used finds it and waits. nil when the table is full.
func (g *refreshGrace) begin(wsp ids.WorkspaceID, id string, now time.Time, window time.Duration) *graceEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, e := range g.entries {
		if now.Sub(e.at) > window+graceWait {
			delete(g.entries, k)
		}
	}
	if len(g.entries) >= maxGraceEntries {
		return nil
	}
	e := &graceEntry{at: now, done: make(chan struct{})}
	g.entries[graceKey{wsp, id}] = e
	return e
}

// settle records the rotation's answer (nil: it failed) and wakes the waiting retries.
func (g *refreshGrace) settle(wsp ids.WorkspaceID, id string, e *graceEntry, successor string, res *core.TokenResult) {
	if e == nil {
		return
	}
	g.mu.Lock()
	e.successor, e.res = successor, res
	if res == nil {
		delete(g.entries, graceKey{wsp, id})
	}
	g.mu.Unlock()
	close(e.done)
}

func (g *refreshGrace) lookup(wsp ids.WorkspaceID, id string) *graceEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.entries[graceKey{wsp, id}]
}

// wait returns the rotation's answer once settled, or nil (failed, or not settled in time).
func (e *graceEntry) wait(ctx context.Context) (*core.TokenResult, string) {
	t := time.NewTimer(graceWait)
	defer t.Stop()
	select {
	case <-e.done:
	case <-ctx.Done():
		return nil, ""
	case <-t.C:
		return nil, ""
	}
	return e.res, e.successor
}

// otherClient reports whether a renewal names another client than the family is bound to. An agent's login from the web admin is
// bound to none: its key alone says who it is.
func otherClient(f store.GetTokenFamilyChainRow, id string) bool {
	bound := deref(f.ClientID)
	return bound != "" && id != bound
}

// graceRetry answers a retry of the refresh token id, used at usedAt and rotated in this instance (e), with the
// rotation's answer, if: it is within the grace window, the family is still live and DPoP-bound, the request comes
// from the family's client (authenticated, for an app's own family) with a fresh proof by the family's key, and
// the successor is unused. ok false: the caller treats it as reuse. What the live check refuses is refused here too, once
// client and proof are good; the answer stays kept, for a retry after the refusal has passed.
func (s *Service) graceRetry(ctx context.Context, wsp ids.WorkspaceID, req core.TokenRequest, pr *proof, family, id string, e *graceEntry) (core.TokenResult, bool, error) {
	res, successor := e.wait(ctx)
	if res == nil || pr == nil {
		return core.TokenResult{}, false, nil
	}
	ok := false
	st := s.standing(ctx, wsp)
	err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		rt, err := q.GetRefreshToken(ctx, string(wsp), id)
		if err != nil || rt.UsedAt == nil || s.now().Sub(*rt.UsedAt) > s.cfg.RefreshGrace {
			return nil
		}
		next, err := q.GetRefreshToken(ctx, string(wsp), successor)
		if err != nil || next.UsedAt != nil || next.FamilyID != family {
			return nil
		}
		l, err := s.loadLineage(ctx, q, wsp, family, st)
		refused := late(err)
		if err != nil && refused == nil {
			if kelso.CodeOf(err) == problem.Internal { // not read, which is no reuse
				return err
			}
			return nil
		}
		leaf := l.leaf()
		if leaf.DpopJkt == nil || pr.jkt != *leaf.DpopJkt || otherClient(leaf, req.ClientID) || appClient(ctx, l) != nil {
			return nil
		}
		// Where no app runs the workspace, a disabled user's client gets its answer too: with only the old refresh token it
		// would be taken for reuse once they are enabled. The tokens in it are refused until then.
		if refused != nil && (st.App != "" || refused.why.Code != problem.UserDisabled) {
			if err := s.spendOAuth(pr); err != nil {
				return err
			}
			return refused
		}
		// The rotation's tokens are of no use once the session was closed. A refusal, not reuse: the client did nothing wrong.
		if err := s.checkRenewalSession(ctx, q, l); err != nil {
			return err
		}
		ok = true
		return s.appendAudit(ctx, q, wsp, "token.refresh_retried", map[string]any{"family": family, "refresh_token": id})
	})
	if err != nil {
		return core.TokenResult{}, false, faultOAuth(st, err, false)
	}
	if !ok {
		return core.TokenResult{}, false, nil
	}
	// A proof is good for one request: a replayed one is refused as a proof, without ending the family.
	if err := s.spendOAuth(pr); err != nil {
		return core.TokenResult{}, true, err
	}
	return *res, true, nil
}
