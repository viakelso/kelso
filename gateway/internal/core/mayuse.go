package core

import (
	"context"
	"errors"

	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// MayUse reports whether a workspace may be used now. Background work that uses it (renews a kept item, sends a
// notification) asks first; what only cleans up doesn't (37 The three classes of work).
type MayUse func(ctx context.Context, wsp WorkspaceID) (bool, error)

// Allows is MayUse that counts an error, and a check nobody set, as no.
func (m MayUse) Allows(ctx context.Context, wsp WorkspaceID) (bool, error) {
	if m == nil {
		return false, errNoCheck
	}
	ok, err := m(ctx, wsp)
	return ok && err == nil, err
}

var errNoCheck = errors.New("core: nothing says whether the workspace may be used")

// AlwaysUsable is MayUse as long as a workspace can be neither suspended nor stopped.
func AlwaysUsable(context.Context, WorkspaceID) (bool, error) { return true, nil }

// Begun is what kelso's own work keeps of the live check it began with: how often the workspace was stopped so far
// (Standing.Epoch) and how often its app's ceiling was narrowed (Standing.Narrowings). Work that began under other numbers
// gets no further grant.
type Begun struct{ Stops, Narrowings int64 }

// InUse is MayUse for work that goes on by itself: it also gives the numbers the work begins under, read in the same moment.
// What began under another number of stops isn't taken up, also once the workspace may be used again.
type InUse func(ctx context.Context, wsp WorkspaceID) (now Begun, may bool, err error)

// CeilingOf reads the ceiling of the app that manages a workspace as it is now, nil when none does.
type CeilingOf func(ctx context.Context, wsp WorkspaceID) (*AppCeiling, error)

// NoCeiling is CeilingOf as long as no app manages a workspace.
func NoCeiling(context.Context, WorkspaceID) (*AppCeiling, error) { return nil, nil }

// Now is InUse that counts an error, and a check nobody set, as no.
func (u InUse) Now(ctx context.Context, wsp WorkspaceID) (now Begun, may bool, err error) {
	if u == nil {
		return Begun{}, false, errNoCheck
	}
	now, may, err = u(ctx, wsp)
	return now, may && err == nil, err
}

// EndCheck is InUse for ending what kelso keeps at a service. It also gives the reason while that has to wait: waits is nil when it
// may go on.
type EndCheck func(ctx context.Context, wsp WorkspaceID) (now Begun, waits *kelso.Error, err error)

// AlwaysEnds is EndCheck as long as a workspace can be neither suspended nor stopped.
func AlwaysEnds(context.Context, WorkspaceID) (Begun, *kelso.Error, error) { return Begun{}, nil, nil }

// AlwaysInUse is InUse as long as a workspace can be neither suspended nor stopped.
func AlwaysInUse(context.Context, WorkspaceID) (Begun, bool, error) { return Begun{}, true, nil }
