package envelope

import (
	"context"
	"crypto"
	"time"

	"viakelso.com/kelso/pkg/keywrap"
)

// Split is the gateway's KeyWrapper: keys of keywrap.WorkspaceDeployment (the gateway identity, the root key) go to
// the keyring that holds them, every workspace key to the envelope Wrapper.
type Split struct {
	Deployment keywrap.KeyWrapper
	Workspaces *Wrapper
}

var _ keywrap.KeyWrapper = Split{}

func (s Split) by(wsp keywrap.WorkspaceID) keywrap.KeyWrapper {
	if wsp == keywrap.WorkspaceDeployment {
		return s.Deployment
	}
	return s.Workspaces
}

// Wrap implements keywrap.KeyWrapper.
func (s Split) Wrap(ctx context.Context, ref keywrap.KeyRef, dek []byte, aad []byte) (keywrap.WrappedKey, error) {
	return s.by(ref.Workspace).Wrap(ctx, ref, dek, aad)
}

// Unwrap implements keywrap.KeyWrapper.
func (s Split) Unwrap(ctx context.Context, w keywrap.WrappedKey, aad []byte) ([]byte, error) {
	return s.by(w.Ref.Workspace).Unwrap(ctx, w, aad)
}

// Sign implements keywrap.KeyWrapper.
func (s Split) Sign(ctx context.Context, ref keywrap.KeyRef, message []byte) ([]byte, error) {
	return s.by(ref.Workspace).Sign(ctx, ref, message)
}

// Public implements keywrap.KeyWrapper.
func (s Split) Public(ctx context.Context, ref keywrap.KeyRef) (crypto.PublicKey, error) {
	return s.by(ref.Workspace).Public(ctx, ref)
}

// MAC implements keywrap.KeyWrapper.
func (s Split) MAC(ctx context.Context, ref keywrap.KeyRef, purpose string, data []byte) ([]byte, error) {
	return s.by(ref.Workspace).MAC(ctx, ref, purpose, data)
}

// Current implements keywrap.KeyWrapper.
func (s Split) Current(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	return s.by(wsp).Current(ctx, wsp, p)
}

// Rotate implements keywrap.KeyWrapper.
func (s Split) Rotate(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	return s.by(wsp).Rotate(ctx, wsp, p)
}

// RotateAbove routes to the envelope Wrapper's RotateAbove (signer.AboveRotator); the deployment's keys have no
// floor to keep.
func (s Split) RotateAbove(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, floor uint32) (keywrap.KeyRef, error) {
	if wsp == keywrap.WorkspaceDeployment {
		return s.Deployment.Rotate(ctx, wsp, p)
	}
	return s.Workspaces.RotateAbove(ctx, wsp, p, floor)
}

// Disable implements keywrap.KeyWrapper; the deployment's keys are never disabled through it.
func (s Split) Disable(ctx context.Context, wsp keywrap.WorkspaceID) error {
	return s.Workspaces.Disable(ctx, wsp)
}

// ScheduleDestroy implements keywrap.KeyWrapper; the deployment's keys are never destroyed through it.
func (s Split) ScheduleDestroy(ctx context.Context, wsp keywrap.WorkspaceID, after time.Duration) error {
	return s.Workspaces.ScheduleDestroy(ctx, wsp, after)
}
