package core

import (
	"context"
	"slices"
	"sync"

	"viakelso.com/kelso/pkg/brokerlocal"
)

// Origin is what content that kelso keeps came by. Before it is handed out, whoever it was fetched for must not have withdrawn
// from a credential that brought it (40 Where it is decided). The zero value says nothing, so nothing is kept or handed out
// by it: CameBy and OfNoService make one.
type Origin struct {
	Connection ConnectionID `json:"connection,omitempty"`
	Consumer   string       `json:"consumer,omitempty"` // Principal.Consumer of whom it was fetched for, "" when nobody knows
	Slots      []string     `json:"slots,omitempty"`    // every slot that may have brought some of it; none is the connection's own
	NoService  bool         `json:"no_service,omitempty"`
}

// CameBy is the origin of what came by these slots of a connection's credentials, its own if none is named.
func CameBy(con ConnectionID, consumer string, slots ...string) Origin {
	slots = slices.Compact(slices.Sorted(slices.Values(slots)))
	if slices.Equal(slots, []string{brokerlocal.SlotDefault}) {
		slots = nil
	}
	return Origin{Connection: con, Consumer: consumer, Slots: slots}
}

// OfNoService is the origin of what no service holds: kelso's own, and what its caller said to it.
func OfNoService() Origin { return Origin{NoService: true} }

// Stated reports whether o says anything.
func (o Origin) Stated() bool { return o.NoService != (o.Connection != "") }

// SlotUse is what a call that hasn't run yet will use: it needs everything that the broker asks for, and not only that nobody
// withdrew.
type SlotUse struct {
	Connection ConnectionID `json:"connection"`
	Consumer   string       `json:"consumer,omitempty"`
	Slots      []string     `json:"slots,omitempty"`   // as Descriptor.Slots
	Scopes     []string     `json:"scopes,omitempty"`  // the op's (manifest.Op.Scopes), none for a raw request or an MCP tool
	History    bool         `json:"history,omitempty"` // as OpDef.TiedHistory
}

// UsedSlots collects by which slots of its connection's credentials a call's content came.
type UsedSlots struct {
	mu    sync.Mutex
	names []string
}

type usedSlotsKey struct{}

// WithUsedSlots returns ctx for what is done for one call: the op runtime tells u of every answer.
func WithUsedSlots(ctx context.Context, u *UsedSlots) context.Context {
	return context.WithValue(ctx, usedSlotsKey{}, u)
}

// UseSlots tells ctx's UsedSlots, if it has one, that an answer came by one of these slots.
func UseSlots(ctx context.Context, slots ...string) {
	if u, ok := ctx.Value(usedSlotsKey{}).(*UsedSlots); ok {
		u.mu.Lock()
		defer u.mu.Unlock()
		u.names = append(u.names, slots...)
	}
}

// SlotsUsed are the slots that ctx's UsedSlots was told of, none without an answer.
func SlotsUsed(ctx context.Context) []string {
	if u, ok := ctx.Value(usedSlotsKey{}).(*UsedSlots); ok {
		return u.List()
	}
	return nil
}

// List are the slots so far, each once.
func (u *UsedSlots) List() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Compact(slices.Sorted(slices.Values(u.names)))
}
