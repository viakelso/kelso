package pool

import (
	"context"
	"crypto"
	"errors"
	"sync"
	"time"

	"viakelso.com/kelso/pkg/keywrap"
)

// The key backend and the register are shared, so a write that never ends in one of them stops every store: no credential
// opens meanwhile. This file notices it.

// ErrStuck is returned by Run when a write to the key backend or the register didn't end, or when anything still ran long after
// the pool was asked to stop. The process must exit: it may still write, so whoever holds the pool's lock must not release it
// before.
var ErrStuck = errors.New("pool: a write doesn't end")

// Backend is a key backend that a pool can use.
type Backend interface {
	keywrap.KeyWrapper
	keywrap.VersionDestroyer
}

// guard knows since when a shared part gets nothing done. Each has its own: one that answers says nothing about the other.
type guard struct {
	mu   sync.Mutex
	open int
	last time.Time // when the last call ended, or the first one began after a rest
	now  func() time.Time
}

func (g *guard) begin() func() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.open == 0 {
		g.last = g.now()
	}
	g.open++
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.open--
		g.last = g.now()
	}
}

// stuck reports whether calls are waiting and none has ended for the time d. That many wait their turn is no sign of it.
func (g *guard) stuck(d time.Duration) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.open > 0 && g.now().Sub(g.last) >= d
}

// guarded is a backend whose calls the guard sees.
type guarded struct {
	b Backend
	g *guard
}

func (k guarded) Sign(ctx context.Context, ref keywrap.KeyRef, message []byte) ([]byte, error) {
	defer k.g.begin()()
	return k.b.Sign(ctx, ref, message)
}

func (k guarded) Public(ctx context.Context, ref keywrap.KeyRef) (crypto.PublicKey, error) {
	defer k.g.begin()()
	return k.b.Public(ctx, ref)
}

func (k guarded) Current(ctx context.Context, ws keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	defer k.g.begin()()
	return k.b.Current(ctx, ws, p)
}

func (k guarded) Rotate(ctx context.Context, ws keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	defer k.g.begin()()
	return k.b.Rotate(ctx, ws, p)
}

func (k guarded) Disable(ctx context.Context, ws keywrap.WorkspaceID) error {
	defer k.g.begin()()
	return k.b.Disable(ctx, ws)
}

func (k guarded) ScheduleDestroy(ctx context.Context, ws keywrap.WorkspaceID, after time.Duration) error {
	defer k.g.begin()()
	return k.b.ScheduleDestroy(ctx, ws, after)
}

func (k guarded) Wrap(ctx context.Context, ref keywrap.KeyRef, dek, aad []byte) (keywrap.WrappedKey, error) {
	defer k.g.begin()()
	return k.b.Wrap(ctx, ref, dek, aad)
}

func (k guarded) Unwrap(ctx context.Context, w keywrap.WrappedKey, aad []byte) ([]byte, error) {
	defer k.g.begin()()
	return k.b.Unwrap(ctx, w, aad)
}

func (k guarded) MAC(ctx context.Context, ref keywrap.KeyRef, purpose string, data []byte) ([]byte, error) {
	defer k.g.begin()()
	return k.b.MAC(ctx, ref, purpose, data)
}

func (k guarded) DestroyOthers(ctx context.Context, keep keywrap.KeyRef) error {
	defer k.g.begin()()
	return k.b.DestroyOthers(ctx, keep)
}

func (k guarded) Versions(ws keywrap.WorkspaceID, p keywrap.Purpose) []keywrap.KeyRef {
	defer k.g.begin()()
	return k.b.Versions(ws, p)
}
