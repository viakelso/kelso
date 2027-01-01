// Package idempotency keeps the Idempotency-Key of op calls and of watch and subscription creations (13 REST
// resources): a retry with the same key and the same request gets the first request's outcome back and runs nothing;
// the same key with another request is a conflict. Lookup reads a key's outcome without the request. Keys are kept for
// the gateway's retention (DefaultRetention) from when their outcome is final: a key never expires while its request
// runs or its approval is open. A key whose request is still in flight answers conflict, and one whose request never
// finished (the gateway stopped) answers unknown_outcome after Stale, so a write is never sent twice because of a
// retry. A key belongs to the exact calling principal (Scope): an app, its user and another app of the same user never
// share one.
//
// What is kept is the outcome's metadata (status, call or approval id, decision or problem code), never the op's
// output: kelso doesn't keep service content beyond a call (23: the event queue is the one exception).
package idempotency

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

const (
	// DefaultRetention is how long a key is kept once its outcome is final, unless the gateway's
	// --idempotency-retention says otherwise: a client that was away for days still finds what became of its write.
	DefaultRetention = 7 * 24 * time.Hour
	// MinRetention is the shortest retention: a client's own retries of one request come within it.
	MinRetention = 10 * time.Minute
	// Stale is how old an unfinished key this process doesn't run (Running) is when its request counts as lost: a
	// retry is then answered unknown_outcome instead of conflict. A running request is never lost, however long.
	Stale = 10 * time.Minute
	// MaxKeyLen bounds a key (the API's maxLength).
	MaxKeyLen = 128
)

// Tx runs fn in a transaction scoped to a workspace (store.Store.WithWorkspace).
type Tx func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error

// Scope is the scope of p's keys: the chain root, the app, the client and the leaf, so one principal can neither
// replay nor probe another's outcomes. It is idempotency_keys.principal_id.
func Scope(p core.Principal) string {
	return string(p.Root()) + "|" + p.App + "|" + p.ClientID + "|" + string(p.ID)
}

// AppScope is Scope of a managed workspace's user who calls with the token that their app holds for them: no agent's, and no
// other app's.
func AppScope(user core.UserID, app core.AppID) string {
	return Scope(core.Principal{ID: core.PrincipalID(user), App: string(app), ClientID: string(app),
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(user)}}})
}

// Outcome is what a retry gets back: the HTTP status of the first response (202: held, final only once the approval
// Ref ended), the call, approval, watch or subscription id it named, and its metadata (the decision, or the
// problem's code, rule and refusal).
type Outcome struct {
	Status int
	Ref    string
	Meta   json.RawMessage
}

// State is how far the request that reserved a key has got.
type State int

// States.
const (
	InFlight State = iota // running
	Lost                  // not running and never finished (the gateway stopped): its outcome is unknown
	Finished              // Entry.Outcome holds how it ended
)

// Entry is a kept key.
type Entry struct {
	State   State
	Outcome Outcome // of a Finished one
}

// entryOf is row as it is at now. running is isRunning from before row was read: a request that finished in between
// is then in flight, never lost.
func entryOf(row store.IdempotencyKey, now time.Time, running bool) Entry {
	if row.ResponseStatus == nil {
		if now.Sub(row.CreatedAt) >= Stale && !running {
			return Entry{State: Lost}
		}
		return Entry{State: InFlight}
	}
	e := Entry{State: Finished, Outcome: Outcome{Status: int(*row.ResponseStatus), Meta: row.Response}}
	if row.ResponseRef != nil {
		e.Outcome.Ref = *row.ResponseRef
	}
	return e
}

// Keys implements the store side. It is safe for concurrent use.
type Keys struct {
	tx        Tx
	clock     core.Clock
	retention time.Duration

	mu      sync.Mutex
	running map[runKey]int // the requests this process runs (Running)
}

type runKey struct{ wsp, scope, key string }

// Running marks the request that reserved key as running in this process until the returned function is called:
// however long it takes, it is in flight, not lost. Its caller defers the function around Finish and Release.
func (k *Keys) Running(wsp core.WorkspaceID, scope, key string) (done func()) {
	r := runKey{string(wsp), scope, key}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.running[r]++
	return func() {
		k.mu.Lock()
		defer k.mu.Unlock()
		// Counted: a retry may reserve a key just released before its first request is done here.
		if k.running[r]--; k.running[r] <= 0 {
			delete(k.running, r)
		}
	}
}

func (k *Keys) isRunning(wsp core.WorkspaceID, scope, key string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.running[runKey{string(wsp), scope, key}] > 0
}

// runningIn lists the workspace's running keys as IdempotencySettle takes them.
func (k *Keys) runningIn(wsp core.WorkspaceID) []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := []string{}
	for r := range k.running {
		if r.wsp == string(wsp) {
			out = append(out, r.scope+"\n"+r.key)
		}
	}
	return out
}

// CheckRetention reports whether keys can be kept for d: at least MinRetention.
func CheckRetention(d time.Duration) error {
	if d < MinRetention {
		return fmt.Errorf("%s: at least %s", d, MinRetention)
	}
	return nil
}

// New returns Keys over tx that keeps a key for retention (0: DefaultRetention); a nil clock is the system clock.
func New(tx Tx, clock core.Clock, retention time.Duration) (*Keys, error) {
	if tx == nil {
		return nil, errors.New("idempotency: Tx is required")
	}
	if retention == 0 {
		retention = DefaultRetention
	}
	if err := CheckRetention(retention); err != nil {
		return nil, fmt.Errorf("idempotency: retention %w", err)
	}
	if clock == nil {
		clock = core.SystemClock{}
	}
	return &Keys{tx: tx, clock: clock, retention: retention, running: map[runKey]int{}}, nil
}

// ValidKey reports whether k is a usable key: 1 to MaxKeyLen printable ASCII characters.
func ValidKey(k string) bool {
	if k == "" || len(k) > MaxKeyLen {
		return false
	}
	for i := 0; i < len(k); i++ {
		if k[i] < 0x21 || k[i] > 0x7e {
			return false
		}
	}
	return true
}

func checkKey(k string) error {
	if !ValidKey(k) {
		return kelso.New(problem.InvalidInput, "Idempotency-Key: 1 to 128 printable ASCII characters")
	}
	return nil
}

// Lookup returns the kept key of scope (Scope), or not_found: never used, freed because nothing was sent, or
// expired. It changes nothing.
func (k *Keys) Lookup(ctx context.Context, wsp core.WorkspaceID, scope string, key string) (Entry, error) {
	if err := checkKey(key); err != nil {
		return Entry{}, err
	}
	now, running := k.clock.Now(), k.isRunning(wsp, scope, key)
	var out Entry
	err := k.tx(ctx, wsp, func(q *store.Queries) error {
		row, err := q.IdempotencyGet(ctx, string(wsp), scope, key)
		switch {
		case store.IsNotFound(err) || err == nil && row.ExpiresAt != nil && !row.ExpiresAt.After(now):
			return kelso.New(problem.NotFound, "Idempotency-Key")
		case err != nil:
			return kelso.Wrap(problem.Internal, err, "")
		}
		out = entryOf(row, now, running)
		return nil
	})
	return out, err
}

// Begin reserves key for the request whose hash is req, in scope (Scope). It returns nil when the caller is to run
// the request (and then Finish or Release it), or the stored outcome of the first request with the same key and
// hash. Another request under the key is conflict; a request in flight is conflict; a lost one is
// unknown_outcome.
func (k *Keys) Begin(ctx context.Context, wsp core.WorkspaceID, scope string, key string, req [32]byte) (*Outcome, error) {
	if err := checkKey(key); err != nil {
		return nil, err
	}
	now, running := k.clock.Now(), k.isRunning(wsp, scope, key)
	var out *Outcome
	err := k.tx(ctx, wsp, func(q *store.Queries) error {
		if err := q.IdempotencyPrune(ctx, string(wsp), scope, now); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		n, err := q.IdempotencyReserve(ctx, store.IdempotencyReserveParams{WorkspaceID: string(wsp),
			PrincipalID: scope, Key: key, RequestHash: req[:], Now: now})
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if n == 1 {
			return nil
		}
		row, err := q.IdempotencyGet(ctx, string(wsp), scope, key)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if !bytes.Equal(row.RequestHash, req[:]) {
			return kelso.New(problem.Conflict, "the Idempotency-Key was used with another request")
		}
		e := entryOf(row, now, running)
		switch e.State {
		case Lost:
			return kelso.New(problem.UnknownOutcome, "the first request with this Idempotency-Key didn't finish; its outcome is unknown")
		case InFlight:
			return kelso.New(problem.Conflict, "a request with this Idempotency-Key is in progress")
		}
		out = &e.Outcome
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Finish records the outcome of the request that reserved key. The retention counts from now, or for a held call
// from when its approval ended (Sweep).
func (k *Keys) Finish(ctx context.Context, wsp core.WorkspaceID, scope string, key string, req [32]byte, o Outcome) error {
	return k.tx(ctx, wsp, func(q *store.Queries) error { return k.FinishIn(ctx, q, wsp, scope, key, req, o) })
}

// FinishIn is Finish in the caller's transaction: a creation's outcome is recorded exactly when what it created is,
// so a failure after the commit never makes a retry create a second one.
func (k *Keys) FinishIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, scope string, key string, req [32]byte, o Outcome) error {
	status := int32(o.Status) //nolint:gosec // an HTTP status
	var expires *time.Time
	if o.Status != http.StatusAccepted {
		t := k.clock.Now().Add(k.retention)
		expires = &t
	}
	var ref *string
	if o.Ref != "" {
		ref = &o.Ref
	}
	if _, err := q.IdempotencyFinish(ctx, store.IdempotencyFinishParams{ResponseStatus: &status, ResponseRef: ref,
		Response: o.Meta, ExpiresAt: expires, WorkspaceID: string(wsp), PrincipalID: scope, Key: key, RequestHash: req[:]}); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return nil
}

// Release frees key when its request ended before anything was sent or created, so a retry runs it. A finished key
// stays.
func (k *Keys) Release(ctx context.Context, wsp core.WorkspaceID, scope string, key string, req [32]byte) error {
	return k.tx(ctx, wsp, func(q *store.Queries) error { return k.ReleaseIn(ctx, q, wsp, scope, key, req) })
}

// ReleaseIn is Release in the caller's transaction, which records that nothing was sent.
func (k *Keys) ReleaseIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, scope string, key string, req [32]byte) error {
	if _, err := q.IdempotencyRelease(ctx, string(wsp), scope, key, req[:]); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return nil
}

// FinishCallIn records the outcome of a call whose gateway is gone, on the key it ran for. A call without a key, or whose
// key is finished or freed, has nothing to record.
func (k *Keys) FinishCallIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, call core.CallID, o Outcome) error {
	if _, err := q.IdempotencyFinishCall(ctx, store.IdempotencyFinishCallParams{ResponseStatus: int32(o.Status), //nolint:gosec // an HTTP status
		CallID: string(call), Response: o.Meta, ExpiresAt: k.clock.Now().Add(k.retention), WorkspaceID: string(wsp)}); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return nil
}

// Sweep starts the retention of the workspace's keys whose request was lost or whose approval ended since the last
// one, and deletes its expired keys (the gateway's minute sweep); Begin prunes only its own scope's.
func (k *Keys) Sweep(ctx context.Context, wsp core.WorkspaceID) (int64, error) {
	now, running := k.clock.Now(), k.runningIn(wsp)
	var n int64
	err := k.tx(ctx, wsp, func(q *store.Queries) (err error) {
		if _, err := q.IdempotencySettle(ctx, now.Add(k.retention), string(wsp), now.Add(-Stale), running); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		n, err = q.IdempotencySweep(ctx, string(wsp), now)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		return nil
	})
	return n, err
}
