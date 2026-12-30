package core

import (
	"context"
	"errors"
)

// MayUse reports whether a workspace may be used now. Background work that uses it (renews a source or a kept item, resumes
// a watch, sends a notification) asks first; what only cleans up doesn't (37 The three classes of work).
type MayUse func(ctx context.Context, wsp WorkspaceID) (bool, error)

// Allows is MayUse that counts an error, and a check nobody set, as no.
func (m MayUse) Allows(ctx context.Context, wsp WorkspaceID) (bool, error) {
	if m == nil {
		return false, errors.New("core: nothing says whether the workspace may be used")
	}
	ok, err := m(ctx, wsp)
	return ok && err == nil, err
}

// AlwaysUsable is MayUse as long as a workspace can be neither suspended nor stopped.
func AlwaysUsable(context.Context, WorkspaceID) (bool, error) { return true, nil }
