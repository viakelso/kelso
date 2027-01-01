package core

import (
	"context"
	"time"
)

// Bundles keeps a person's access bundles: saved selections of connections with a name (05 Access bundles). A bundle gives no
// access by itself: a login copies its list, or follows it when its person said so. Only the person's own login may call it, on the web or
// from the command line; an agent, an app or somebody else learns nothing of them, an admin included.
type Bundles interface {
	ListBundles(ctx context.Context, p Principal) ([]Bundle, error)
	GetBundle(ctx context.Context, p Principal, id string) (Bundle, error)
	CreateBundle(ctx context.Context, p Principal, w BundleWrite) (Bundle, error)
	// UpdateBundle replaces the whole bundle, when w.Version is still its version. Entries it has already may stay
	// although their connection can't be used any more. Adding one to a bundle that logins follow asks for a step-up that showed
	// them (BundleStepUpDetails).
	UpdateBundle(ctx context.Context, p Principal, id string, w BundleWrite) (Bundle, error)
	// BundleStepUpDetails is what a person confirms of that change, nil when it widens nothing.
	BundleStepUpDetails(ctx context.Context, p Principal, id string, w BundleWrite) ([]string, error)
	// DeleteBundle deletes a bundle. The agents authorized from it keep what they have; a login that follows it loses it. Conflict
	// if that hits somebody harder than the person was shown.
	DeleteBundle(ctx context.Context, p Principal, id string, shown ShownFollowers) error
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
	Followers   []Follower
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Follower is an agent, or a device, with a living login that follows a bundle.
type Follower struct {
	Named
	OnlyThis bool // without the bundle, its logins that follow it reach nothing
	// Loses is what they lose with the bundle: what they can use of it and have from nowhere else.
	Loses []ConnectionID
	Lost  []string // connections that were taken from each of these logins, so the bundle gives them to none
}

// ShownFollowers is what a person was shown before they delete a bundle, by ids. The zero value says that nobody follows it.
type ShownFollowers struct {
	All      []string
	OnlyThis []string // those of them who then reach nothing
}

// FollowBundle is a bundle that a new login is to follow, at the version its person was shown.
type FollowBundle struct {
	Bundle  string `json:"bundle"`
	Version int    `json:"version"`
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
