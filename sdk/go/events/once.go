package events

import (
	"container/list"
	"context"
	"errors"
	"sync"
)

// Store remembers which event ids were processed, for Once. Event ids of service events are stable per item
// version, so a redelivery, a resent batch and two overlapping watches all carry the same id.
//
// For effects that must happen exactly once, implement Store on the application's own database and record the id
// in the same transaction as the effect (Done is then a no-op, and Seen reads that table): Once alone can't make a
// crash between the effect and Done atomic.
type Store interface {
	// Seen reports whether id was processed.
	Seen(ctx context.Context, id string) (bool, error)
	// Done records that id was processed.
	Done(ctx context.Context, id string) error
}

// Once wraps h so that each event id is handed to it at most once while store remembers the id: an event whose id
// store has seen is skipped (and so acknowledged), and an id is recorded only after h returned nil, so a failed
// event is tried again. Run calls its handler for one event at a time, so Once needs no lock of its own; with a
// Store shared between consumers, two of them can still process the same id at once unless Store serialises them.
func Once(store Store, h Handler) Handler {
	if store == nil || h == nil {
		return func(context.Context, Event) error { return errors.New("events: Once needs a store and a handler") }
	}
	return func(ctx context.Context, e Event) error {
		seen, err := store.Seen(ctx, e.ID)
		if err != nil {
			return err
		}
		if seen {
			return nil
		}
		if err := h(ctx, e); err != nil {
			return err
		}
		return store.Done(ctx, e.ID)
	}
}

// MemoryStore is a Store in memory that keeps the most recent ids, up to a bound, forgetting the oldest first. It
// suits a consumer whose effects are themselves idempotent or whose process lifetime is the dedupe window: it
// forgets everything on restart. It is safe for concurrent use.
type MemoryStore struct {
	mu    sync.Mutex
	max   int
	order *list.List // of string, oldest at the front
	ids   map[string]*list.Element
}

// DefaultMemoryIDs is the bound of NewMemoryStore(0): a subscription holds at most 10 000 unacknowledged events, so
// this covers a full queue delivered again.
const DefaultMemoryIDs = 10000

// NewMemoryStore returns a MemoryStore that keeps up to max ids (DefaultMemoryIDs when max ≤ 0).
func NewMemoryStore(max int) *MemoryStore {
	if max <= 0 {
		max = DefaultMemoryIDs
	}
	return &MemoryStore{max: max, order: list.New(), ids: map[string]*list.Element{}}
}

// Seen implements Store.
func (m *MemoryStore) Seen(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.ids[id]
	return ok, nil
}

// Done implements Store. Recording an id again makes it the most recent.
func (m *MemoryStore) Done(_ context.Context, id string) error {
	if id == "" {
		return errors.New("events: empty event id")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if el, ok := m.ids[id]; ok {
		m.order.MoveToBack(el)
		return nil
	}
	m.ids[id] = m.order.PushBack(id)
	for m.order.Len() > m.max {
		old := m.order.Front()
		m.order.Remove(old)
		delete(m.ids, old.Value.(string)) //nolint:forcetypeassert // only strings are stored
	}
	return nil
}

// Len returns how many ids the store remembers.
func (m *MemoryStore) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.order.Len()
}
