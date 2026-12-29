package signer

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"slices"
	"time"

	"viakelso.com/kelso/pkg/keywrap"
)

// Mux is the gateway's Signer when signing keys may sit in more than one backend. Existing keys are reached by their
// reference's backend: a ref whose Backend names a registered remote goes there, every other ref to the file
// default (the KeyWrapper: envelope and keyring). New workspace signing keys are made in the backend Create names
// (the default when empty), numbered above every version any backend holds, so a purpose's versions keep rising
// when a workspace moves to a KMS and its old versions keep verifying until they expire.
//
// The deployment's keys (keywrap.WorkspaceDeployment: the gateway identity) always stay in the default backend.
type Mux struct {
	Default keywrap.Signer
	Remotes map[string]keywrap.Signer // by KeyRef.Backend
	Create  string                    // the backend new workspace signing keys go to; "" for Default
}

var (
	_ keywrap.Signer = Mux{}
	_ AboveRotator   = Mux{}
)

// ErrUnknownBackend is returned when Create names no registered remote.
var ErrUnknownBackend = errors.New("signer: no signing backend of that name is configured")

func (m Mux) by(ref keywrap.KeyRef) keywrap.Signer {
	if ref.Workspace != keywrap.WorkspaceDeployment {
		if s, ok := m.Remotes[ref.Backend]; ok {
			return s
		}
	}
	return m.Default
}

func (m Mux) creator(wsp keywrap.WorkspaceID) (keywrap.Signer, error) {
	if m.Create == "" || wsp == keywrap.WorkspaceDeployment {
		return m.Default, nil
	}
	s, ok := m.Remotes[m.Create]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownBackend, m.Create)
	}
	return s, nil
}

func (m Mux) all() []keywrap.Signer {
	out := []keywrap.Signer{m.Default}
	names := make([]string, 0, len(m.Remotes))
	for n := range m.Remotes {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		out = append(out, m.Remotes[n])
	}
	return out
}

// Sign implements keywrap.Signer.
func (m Mux) Sign(ctx context.Context, ref keywrap.KeyRef, message []byte) ([]byte, error) {
	return m.by(ref).Sign(ctx, ref, message)
}

// Public implements keywrap.Signer.
func (m Mux) Public(ctx context.Context, ref keywrap.KeyRef) (crypto.PublicKey, error) {
	return m.by(ref).Public(ctx, ref)
}

// Current implements keywrap.Signer: the newest version any backend holds for the workspace and purpose.
func (m Mux) Current(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	if wsp == keywrap.WorkspaceDeployment {
		return m.Default.Current(ctx, wsp, p)
	}
	var best keywrap.KeyRef
	for _, s := range m.all() {
		ref, err := s.Current(ctx, wsp, p)
		switch {
		case errors.Is(err, keywrap.ErrNotFound), errors.Is(err, keywrap.ErrUnsupported):
			continue
		case err != nil:
			return keywrap.KeyRef{}, err
		}
		if ref.Version > best.Version {
			best = ref
		}
	}
	if best.Version == 0 {
		return keywrap.KeyRef{}, fmt.Errorf("%w: workspace %s, purpose %s", keywrap.ErrNotFound, wsp, p)
	}
	return best, nil
}

// Rotate implements keywrap.Signer.
func (m Mux) Rotate(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	return m.RotateAbove(ctx, wsp, p, 0)
}

// RotateAbove implements AboveRotator: the new version goes to the Create backend, above floor and above every
// version any backend holds.
func (m Mux) RotateAbove(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, floor uint32) (keywrap.KeyRef, error) {
	s, err := m.creator(wsp)
	if err != nil {
		return keywrap.KeyRef{}, err
	}
	if wsp != keywrap.WorkspaceDeployment {
		cur, err := m.Current(ctx, wsp, p)
		switch {
		case err == nil:
			floor = max(floor, cur.Version)
		case !errors.Is(err, keywrap.ErrNotFound):
			return keywrap.KeyRef{}, err
		}
	}
	if ar, ok := s.(AboveRotator); ok {
		return ar.RotateAbove(ctx, wsp, p, floor)
	}
	ref, err := s.Rotate(ctx, wsp, p)
	if err != nil {
		return keywrap.KeyRef{}, err
	}
	if ref.Version <= floor {
		return keywrap.KeyRef{}, fmt.Errorf("signer: backend %s made %s version %d, not above %d", ref.Backend, p, ref.Version, floor)
	}
	return ref, nil
}

// Disable implements keywrap.Signer: every backend disables the workspace's keys; all are tried, the first error is
// returned.
func (m Mux) Disable(ctx context.Context, wsp keywrap.WorkspaceID) error {
	var errs []error
	for _, s := range m.all() {
		errs = append(errs, s.Disable(ctx, wsp))
	}
	return errors.Join(errs...)
}

// ScheduleDestroy implements keywrap.Signer, in every backend.
func (m Mux) ScheduleDestroy(ctx context.Context, wsp keywrap.WorkspaceID, after time.Duration) error {
	var errs []error
	for _, s := range m.all() {
		errs = append(errs, s.ScheduleDestroy(ctx, wsp, after))
	}
	return errors.Join(errs...)
}
