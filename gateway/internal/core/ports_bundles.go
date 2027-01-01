package core

import (
	"context"
	"time"
)

// Bundles keeps a person's access bundles: saved selections of connections with a name (05 Access bundles). A bundle gives no
// access: a login copies its list, and no check of a request reads it. Only the person's own login may call it, on the web or
// from the command line; an agent, an app or somebody else learns nothing of them, an admin included.
type Bundles interface {
	ListBundles(ctx context.Context, p Principal) ([]Bundle, error)
	GetBundle(ctx context.Context, p Principal, id string) (Bundle, error)
	CreateBundle(ctx context.Context, p Principal, w BundleWrite) (Bundle, error)
	// UpdateBundle replaces the whole bundle, when w.Version is still its version. Entries it has already may stay
	// although their connection can't be used any more.
	UpdateBundle(ctx context.Context, p Principal, id string, w BundleWrite) (Bundle, error)
	// DeleteBundle deletes a bundle. The agents authorized from it keep what they have.
	DeleteBundle(ctx context.Context, p Principal, id string) error
}

// BundleWrite is what a person saves. Connections are ids or labels.
type BundleWrite struct {
	Name        string
	Description string
	Connections []string
	Version     int
}

// Bundle is a saved selection as its person sees it.
type Bundle struct {
	ID          string
	Name        string
	Description string
	Version     int
	Entries     []BundleEntry
	Agents      []Named // the active agents that were authorized from it, as far as the page or the command line said so
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// What has become of a bundle's connection.
const (
	EntryUsable      = "usable"
	EntryUnavailable = "unavailable" // disabled, or the person can't use it now
	EntryRemoved     = "removed"
)

// BundleEntry is one connection of a bundle. Label is empty when the person can't use it: its name is no longer theirs to see.
type BundleEntry struct {
	Connection ConnectionID
	Label      string
	State      string
}

// Named is something with an id and the name its person gave it.
type Named struct {
	ID   string
	Name string
}
