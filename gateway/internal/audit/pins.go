package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/tlog"
)

// The log's anchor outside the database (12 Verification; no witnesses cosign it). For each workspace the gateway keeps
// a pin: the log keys it trusts, each with its window of checkpoint sizes (tlog.KeyPin), and the last checkpoint it
// signed. The database is not trusted for either:
//
//   - Signing: before signing a new checkpoint the gateway proves the new tree consistent with the pinned
//     checkpoint, so a database writer who rewrites history (even after deleting the stored checkpoints) gets an
//     alarm, not a signature. Only pinned keys sign; a staged key joins the pin through the checkpoint it co-signs
//     with a pinned key (11 Rotation), and a key that left the active and staged set gets the end of its window.
//   - Verifying: VerifyLog checks checkpoints against the pinned keys and their windows, never against the
//     public keys in workspace_keys, and compares the log with the pinned checkpoint (a rollback below it is
//     checkpoint_beyond_log, a rewrite is checkpoint_root or checkpoint_fork).
//
// The pinned keys are what discovery publishes (public_keys) for the CLI to pin at login.

// Pin is one workspace's pin.
type Pin struct {
	Keys []tlog.KeyPin `json:"keys"`
	// Checkpoint is the last checkpoint this gateway signed (signed note); empty before the first.
	Checkpoint string `json:"checkpoint,omitempty"`
}

// PinStore keeps pins outside the database. Implementations must make a pin unforgeable by a database writer:
// FilePins seals it under the workspace's data key through the KeyWrapper.
type PinStore interface {
	// Lock serializes checkpoint signing for a workspace among the Logs sharing this store: the pin is read, checked
	// and advanced under it. FilePins and MemoryPins lock within the process; one gateway process owns a pin directory
	// (there is one instance; the instance holding a workspace's sequencer lease signs).
	Lock(wsp core.WorkspaceID) (unlock func())
	// Load returns the workspace's pin; ok is false when there is none yet.
	Load(ctx context.Context, wsp core.WorkspaceID) (p Pin, ok bool, err error)
	// Save replaces the workspace's pin durably.
	Save(ctx context.Context, wsp core.WorkspaceID, p Pin) error
}

// Pin errors. ErrRollback and ErrFork are alarms: the database no longer extends what the gateway signed.
var (
	ErrNoPins      = errors.New("audit: Config.Pins is required (the log's anchor outside the database)")
	ErrRollback    = errors.New("audit: ALARM: the stored log is shorter than the last checkpoint this gateway signed")
	ErrFork        = errors.New("audit: ALARM: the stored log doesn't extend the last checkpoint this gateway signed")
	ErrUnpinnedKey = errors.New("audit: ALARM: no pinned log key may sign; refusing to sign with keys only the database vouches for")
	ErrNotAdopted  = errors.New("audit: the log has checkpoints but no pin: adopt it (Log.AdoptPin) after verifying it")
	ErrBadPin      = errors.New("audit: the stored pin is malformed or was tampered with")
)

// FilePins stores each workspace's pin in dir as <workspace>.pin, sealed (AES-256-GCM) with a fresh DEK wrapped under
// the workspace's data key, bound to the workspace. Files are written atomically (temp file and rename), mode 0600.
type FilePins struct {
	dir   string
	km    *keys.Manager
	locks workspaceLocks
}

// workspaceLocks is one mutex per workspace.
type workspaceLocks struct {
	mu sync.Mutex
	m  map[core.WorkspaceID]*sync.Mutex
}

func (t *workspaceLocks) Lock(wsp core.WorkspaceID) func() {
	t.mu.Lock()
	if t.m == nil {
		t.m = map[core.WorkspaceID]*sync.Mutex{}
	}
	l, ok := t.m[wsp]
	if !ok {
		l = &sync.Mutex{}
		t.m[wsp] = l
	}
	t.mu.Unlock()
	l.Lock()
	return l.Unlock
}

// NewFilePins returns a FilePins over dir, creating it (0700) if needed.
func NewFilePins(dir string, km *keys.Manager) (*FilePins, error) {
	if dir == "" || km == nil {
		return nil, ErrNoPins
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("audit: pin directory: %w", err)
	}
	return &FilePins{dir: dir, km: km}, nil
}

type pinFile struct {
	V         int    `json:"v"`
	Workspace string `json:"workspace"`
	DEK       []byte `json:"wdek"`
	KeyRef    string `json:"kref"`
	Sealed    []byte `json:"ct"`
}

func pinAAD(wsp core.WorkspaceID) []byte { return aead.Frame("kelso-audit-pin-v1", string(wsp)) }

func (f *FilePins) path(wsp core.WorkspaceID) (string, error) {
	if ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return "", fmt.Errorf("%w: workspace", ErrBadPin)
	}
	return filepath.Join(f.dir, string(wsp)+".pin"), nil
}

// Lock implements PinStore.
func (f *FilePins) Lock(wsp core.WorkspaceID) func() { return f.locks.Lock(wsp) }

// Load implements PinStore.
func (f *FilePins) Load(ctx context.Context, wsp core.WorkspaceID) (Pin, bool, error) {
	p, err := f.path(wsp)
	if err != nil {
		return Pin{}, false, err
	}
	raw, err := os.ReadFile(p) // #nosec G304 -- the name is a checked workspace id under the configured directory
	if errors.Is(err, os.ErrNotExist) {
		return Pin{}, false, nil
	}
	if err != nil {
		return Pin{}, false, fmt.Errorf("audit: read pin: %w", err)
	}
	var pf pinFile
	if json.Unmarshal(raw, &pf) != nil || pf.V != 1 || pf.Workspace != string(wsp) {
		return Pin{}, false, ErrBadPin
	}
	dek, err := f.km.OpenDEK(ctx, wsp, keys.Wrapped{DEK: pf.DEK, KeyRef: pf.KeyRef}, pinAAD(wsp))
	if err != nil {
		// A cancelled context (the gateway shutting down) or a deadline is not evidence of tampering.
		if cerr := ctx.Err(); cerr != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Pin{}, false, fmt.Errorf("audit: read pin: %w", errors.Join(cerr, err))
		}
		return Pin{}, false, fmt.Errorf("%w: %w", ErrBadPin, err)
	}
	defer clear(dek)
	pt, err := aead.OpenWithKey(dek, pf.Sealed, pinAAD(wsp))
	if err != nil {
		return Pin{}, false, ErrBadPin
	}
	var pin Pin
	if json.Unmarshal(pt, &pin) != nil {
		return Pin{}, false, ErrBadPin
	}
	return pin, true, nil
}

// Save implements PinStore.
func (f *FilePins) Save(ctx context.Context, wsp core.WorkspaceID, pin Pin) error {
	p, err := f.path(wsp)
	if err != nil {
		return err
	}
	pt, err := json.Marshal(pin)
	if err != nil {
		return err
	}
	dek, w, err := f.km.NewDEK(ctx, wsp, pinAAD(wsp))
	if err != nil {
		return fmt.Errorf("audit: seal pin: %w", err)
	}
	defer clear(dek)
	ct, err := aead.SealWithKey(dek, pt, pinAAD(wsp))
	if err != nil {
		return fmt.Errorf("audit: seal pin: %w", err)
	}
	raw, err := json.Marshal(pinFile{V: 1, Workspace: string(wsp), DEK: w.DEK, KeyRef: w.KeyRef, Sealed: ct})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(f.dir, ".pin-*")
	if err != nil {
		return fmt.Errorf("audit: write pin: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("audit: write pin: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("audit: write pin: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("audit: write pin: %w", err)
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		return fmt.Errorf("audit: write pin: %w", err)
	}
	return nil
}

// tornAge is how old a file of a Save must be to be a leftover of a gateway that ended before it was renamed.
const tornAge = time.Hour

// Sweep removes the pins of the workspaces that gone names among those that have one: their logs are never signed again. It
// also removes what a Save that never ended left behind, whichever workspace's it is. A gateway that was off while a workspace
// was deleted does it when it returns.
func (f *FilePins) Sweep(ctx context.Context, gone func(ctx context.Context, wsps []core.WorkspaceID) ([]core.WorkspaceID, error)) error {
	files, err := os.ReadDir(f.dir)
	if err != nil {
		return fmt.Errorf("audit: read the pin directory: %w", err)
	}
	var pinned []core.WorkspaceID
	var errs []error
	for _, file := range files {
		if wsp, ok := strings.CutSuffix(file.Name(), ".pin"); ok && ids.Check(ids.PrefixWorkspace, wsp) == nil {
			pinned = append(pinned, core.WorkspaceID(wsp))
			continue
		}
		if !strings.HasPrefix(file.Name(), ".pin-") {
			continue
		}
		if i, err := file.Info(); err == nil && time.Since(i.ModTime()) > tornAge {
			errs = append(errs, removeFile(filepath.Join(f.dir, file.Name())))
		}
	}
	if len(pinned) == 0 {
		return errors.Join(errs...)
	}
	left, err := gone(ctx, pinned)
	errs = append(errs, err)
	for _, wsp := range left {
		p, err := f.path(wsp)
		if err == nil {
			unlock := f.Lock(wsp)
			err = removeFile(p)
			unlock()
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func removeFile(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("audit: remove a pin: %w", err)
	}
	return nil
}

// MemoryPins is an in-process PinStore for tests and single-run tools. It is not durable.
type MemoryPins struct {
	mu    sync.Mutex
	pins  map[core.WorkspaceID]Pin
	locks workspaceLocks
}

// Lock implements PinStore.
func (m *MemoryPins) Lock(wsp core.WorkspaceID) func() { return m.locks.Lock(wsp) }

// NewMemoryPins returns an empty MemoryPins.
func NewMemoryPins() *MemoryPins { return &MemoryPins{pins: map[core.WorkspaceID]Pin{}} }

// Load implements PinStore.
func (m *MemoryPins) Load(_ context.Context, wsp core.WorkspaceID) (Pin, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pins[wsp]
	p.Keys = append([]tlog.KeyPin(nil), p.Keys...)
	return p, ok, nil
}

// Save implements PinStore.
func (m *MemoryPins) Save(_ context.Context, wsp core.WorkspaceID, p Pin) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p.Keys = append([]tlog.KeyPin(nil), p.Keys...)
	m.pins[wsp] = p
	return nil
}

// keyPins returns the workspace's pinned keys as a tlog key set, and the pinned checkpoint opened under them.
func (l *Log) keyPins(ctx context.Context, wsp core.WorkspaceID) (*tlog.KeyPins, *tlog.Opened, Pin, bool, error) {
	pin, ok, err := l.cfg.Pins.Load(ctx, wsp)
	if err != nil || !ok {
		return nil, nil, pin, ok, err
	}
	ks, err := tlog.NewKeyPins(l.Origin(wsp), pin.Keys)
	if err != nil {
		return nil, nil, pin, ok, fmt.Errorf("%w: %w", ErrBadPin, err)
	}
	if pin.Checkpoint == "" {
		return ks, nil, pin, ok, nil
	}
	o, err := tlog.OpenPinned(pin.Checkpoint, ks)
	if err != nil {
		return nil, nil, pin, ok, fmt.Errorf("%w: pinned checkpoint: %w", ErrBadPin, err)
	}
	return ks, &o, pin, ok, nil
}

// PinnedKeys returns the log keys the gateway trusts for a workspace, with their windows: what discovery publishes
// (public_keys) and the CLI pins at login. Empty before the first checkpoint.
func (l *Log) PinnedKeys(ctx context.Context, wsp core.WorkspaceID) ([]tlog.KeyPin, error) {
	pin, _, err := l.cfg.Pins.Load(ctx, wsp)
	if err != nil {
		return nil, err
	}
	return pin.Keys, nil
}
