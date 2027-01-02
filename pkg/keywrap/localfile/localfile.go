// Package localfile is the self-hosted KeyWrapper backend: a keyring file (11 Key hierarchy) holding every key
// version per workspace and purpose.
//
//   - The file must be private: a regular file, mode 0600 or stricter, owned by the current user. New refuses any
//     other file, so a keyring that became group- or world-readable stops the process instead of being used.
//   - Every change (Rotate, Disable, ScheduleDestroy, Prune) replaces the file atomically: the new keyring is
//     written in full to a fresh 0600 sibling, flushed, read back and parsed, renamed over the old file, and the
//     directory is flushed. A crash or a full disk leaves either the old keyring or the new one, never a partial
//     file, and no temporary file behind.
//   - Key bytes never leave the package: Wrap/Unwrap (AES-256-GCM, purposes data and credential), Sign/Public
//     (Ed25519, the signing purposes) and MAC (HMAC-SHA-256, purpose mac) operate inside it.
//   - A keyring belongs to one process at a time. Processes that change it offline (rotate, prune, init) take its
//     writer lock (Lock) first, so two of them can't each write a copy that lacks the other's change.
//   - The file is plain by default. It can be sealed by a key service (Seal, Open): then a copy of it opens only with
//     that service.
//
// Keys are created by Rotate: the first Rotate for a workspace and purpose creates version 1.
package localfile

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap"
)

// Backend is the KeyRef.Backend of this package.
const Backend = "localfile"

// FormatVersion is the keyring file format version.
const FormatVersion = 1

// MaxFileSize bounds the keyring file read by New.
const MaxFileSize = 16 << 20

// Algorithms of keys in the file.
const (
	algAES256  = "A256GCM"
	algEd25519 = "Ed25519"
	algHMAC    = "HS256"
)

// Key states.
const (
	stateActive   = "active"
	stateDisabled = "disabled"
)

// ErrInsecureFile is returned by New for a keyring file that is not private.
var ErrInsecureFile = errors.New("localfile: keyring file is not private (must be a regular file owned by this user " +
	"with no group or other permissions, e.g. 0600, in a directory that only its owner can write)")

// ErrExists is returned by Create when the file already exists.
var ErrExists = errors.New("localfile: keyring file already exists")

type fileKey struct {
	Workspace keywrap.WorkspaceID `json:"workspace"`
	Purpose   keywrap.Purpose     `json:"purpose"`
	KeyID     string              `json:"key_id"`
	Version   uint32              `json:"version"`
	Alg       string              `json:"alg"`
	Secret    []byte              `json:"secret"` // AES or HMAC key, or Ed25519 seed (base64 in the file)
	State     string              `json:"state"`
	Created   time.Time           `json:"created"`
}

type file struct {
	V    int       `json:"v"`
	Keys []fileKey `json:"keys"`
	// Disabled lists workspaces that Disable or ScheduleDestroy shredded. It is sticky: no key of such a workspace can
	// be used or created again in this keyring.
	Disabled []keywrap.WorkspaceID `json:"disabled_workspaces,omitempty"`
}

func (f file) disabled(t keywrap.WorkspaceID) bool { return slices.Contains(f.Disabled, t) }

func (f file) clone() file {
	return file{V: f.V, Keys: slices.Clone(f.Keys), Disabled: slices.Clone(f.Disabled)}
}

func (f *file) disable(t keywrap.WorkspaceID) {
	if !f.disabled(t) {
		f.Disabled = append(f.Disabled, t)
	}
}

// Keyring is a keywrap.KeyWrapper over a keyring file. It is safe for concurrent use within one process.
type Keyring struct {
	path string
	mu   sync.RWMutex
	f    file
	seal *seal // nil for a plain file

	// Test hooks.
	beforeRename func() error
	write        func(f *os.File, b []byte) (int, error)
}

var (
	_ keywrap.KeyWrapper       = (*Keyring)(nil)
	_ keywrap.VersionDestroyer = (*Keyring)(nil)
)

// Create writes a new, empty keyring file at path with mode 0600, creating its directory with mode 0700 if
// needed. It refuses to overwrite an existing file.
func Create(path string) error {
	return CreateFrom(context.Background(), path, nil, "", nil)
}

// create writes b to a new file at path.
func create(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("localfile: create directory: %w", err)
	}
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // path is operator configuration
	if errors.Is(err, os.ErrExist) {
		return ErrExists
	}
	if err != nil {
		return fmt.Errorf("localfile: create: %w", err)
	}
	if _, err := fh.Write(b); err != nil {
		_ = fh.Close()
		_ = os.Remove(path)
		return fmt.Errorf("localfile: create: %w", err)
	}
	if err := fh.Sync(); err != nil {
		_ = fh.Close()
		_ = os.Remove(path)
		return fmt.Errorf("localfile: create: %w", err)
	}
	if err := fh.Close(); err != nil {
		return fmt.Errorf("localfile: create: %w", err)
	}
	return syncDir(filepath.Dir(path))
}

// New opens the keyring file at path. It refuses a file that isn't private (ErrInsecureFile) or doesn't parse.
//
// A symlinked path is resolved once here, so later replacements write the real file. The directory holding the file
// must not be writable by group or others, or another user could delete or swap the keyring.
//
// A sealed file is ErrSealed: Open reads both kinds.
func New(path string) (*Keyring, error) {
	path, b, err := read(path)
	if err != nil {
		return nil, err
	}
	if _, sealed, err := decodeSealed(b); err != nil {
		return nil, err
	} else if sealed {
		return nil, ErrSealed
	}
	return openPlain(path, b)
}

func openPlain(path string, b []byte) (*Keyring, error) {
	if len(b) > MaxFileSize {
		return nil, errors.New("localfile: keyring file too large")
	}
	f, err := decode(b)
	if err != nil {
		return nil, err
	}
	return &Keyring{path: path, f: f}, nil
}

// read returns the content of a private keyring file, and its path without symlinks.
func read(path string) (string, []byte, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", nil, fmt.Errorf("localfile: open keyring: %w", err)
	}
	path = resolved
	dst, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return "", nil, fmt.Errorf("localfile: stat keyring directory: %w", err)
	}
	if dst.Mode().Perm()&0o022 != 0 {
		return "", nil, ErrInsecureFile
	}
	fh, err := os.Open(path) //nolint:gosec // path is operator configuration
	if err != nil {
		return "", nil, fmt.Errorf("localfile: open keyring: %w", err)
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil {
		return "", nil, fmt.Errorf("localfile: stat keyring: %w", err)
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 || !ownedByCurrentUser(st) {
		return "", nil, ErrInsecureFile
	}
	b, err := io.ReadAll(io.LimitReader(fh, maxSealedSize+1))
	if err != nil {
		return "", nil, fmt.Errorf("localfile: read keyring: %w", err)
	}
	if len(b) > maxSealedSize {
		return "", nil, errors.New("localfile: keyring file too large")
	}
	return path, b, nil
}

func encode(f file) ([]byte, error) {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, errors.New("localfile: encode keyring")
	}
	return append(b, '\n'), nil
}

// decode parses and validates a keyring. Its errors never include key material.
func decode(b []byte) (file, error) {
	var f file
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil || d.More() {
		return file{}, errors.New("localfile: keyring file is not valid JSON of the expected shape")
	}
	if f.V != FormatVersion {
		return file{}, errors.New("localfile: unsupported keyring format version")
	}
	seen := map[string]bool{}
	for _, k := range f.Keys {
		id := fmt.Sprintf("%s\x00%s\x00%d", k.Workspace, k.Purpose, k.Version)
		alg, ok := algFor(k.Purpose)
		switch {
		case !ok || k.Alg != alg || k.Workspace == "" || k.KeyID == "" || k.Version == 0 || seen[id]:
			return file{}, errors.New("localfile: keyring file has an invalid key entry")
		case len(k.Secret) != 32:
			return file{}, errors.New("localfile: keyring file has a key of the wrong size")
		case k.State != stateActive && k.State != stateDisabled:
			return file{}, errors.New("localfile: keyring file has a key in an unknown state")
		}
		seen[id] = true
	}
	for _, t := range f.Disabled {
		if t == "" {
			return file{}, errors.New("localfile: keyring file has an empty disabled workspace")
		}
	}
	return f, nil
}

func algFor(p keywrap.Purpose) (string, bool) {
	switch p {
	case keywrap.PurposeData, keywrap.PurposeCredential, keywrap.PurposeEventQueue, keywrap.PurposeFileHandle, keywrap.PurposeRoot,
		keywrap.PurposeBrokerIdentity:
		return algAES256, true
	case keywrap.PurposeTokenSign, keywrap.PurposeGrantSign, keywrap.PurposeLogSign, keywrap.PurposeGatewayIdentity:
		return algEd25519, true
	case keywrap.PurposeMAC, keywrap.PurposeEventCursor:
		return algHMAC, true
	}
	return "", false
}

// find returns the key for ref, checking backend, algorithm and state.
func (k *Keyring) find(ref keywrap.KeyRef, alg string) (fileKey, error) {
	if ref.Backend != Backend {
		return fileKey{}, fmt.Errorf("%w: backend %q", keywrap.ErrUnsupported, ref.Backend)
	}
	if k.f.disabled(ref.Workspace) {
		return fileKey{}, fmt.Errorf("%w: workspace %s", keywrap.ErrDisabled, ref.Workspace)
	}
	for _, fk := range k.f.Keys {
		if fk.Workspace == ref.Workspace && fk.Purpose == ref.Purpose && fk.KeyID == ref.KeyID && fk.Version == ref.Version {
			if fk.Alg != alg {
				return fileKey{}, fmt.Errorf("%w: %s key used as %s", keywrap.ErrUnsupported, fk.Alg, alg)
			}
			if fk.State != stateActive {
				return fileKey{}, fmt.Errorf("%w: %s", keywrap.ErrDisabled, describe(ref))
			}
			return fk, nil
		}
	}
	return fileKey{}, fmt.Errorf("%w: %s is not in the keyring", keywrap.ErrNotFound, describe(ref))
}

func describe(ref keywrap.KeyRef) string {
	return fmt.Sprintf("key %s version %d (workspace %s, purpose %s)", ref.KeyID, ref.Version, ref.Workspace, ref.Purpose)
}

func refOf(fk fileKey) keywrap.KeyRef {
	return keywrap.KeyRef{Backend: Backend, Workspace: fk.Workspace, Purpose: fk.Purpose, KeyID: fk.KeyID, Version: fk.Version}
}

// wrapAAD binds the key reference into the wrap, in addition to the caller's AAD.
func wrapAAD(ref keywrap.KeyRef, aad []byte) []byte {
	b := aead.Frame("localfile.wrap", string(ref.Workspace), string(ref.Purpose), ref.KeyID)
	b = binary.BigEndian.AppendUint32(b, ref.Version)
	return append(b, aad...)
}

// Wrap encrypts dek (32 bytes) under the AES key ref, binding aad and ref.
func (k *Keyring) Wrap(_ context.Context, ref keywrap.KeyRef, dek []byte, aad []byte) (keywrap.WrappedKey, error) {
	if len(dek) != aead.KeySize {
		return keywrap.WrappedKey{}, errors.New("localfile: DEK must be 32 bytes")
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	fk, err := k.find(ref, algAES256)
	if err != nil {
		return keywrap.WrappedKey{}, err
	}
	ct, err := aead.SealWithKey(fk.Secret, dek, wrapAAD(ref, aad))
	if err != nil {
		return keywrap.WrappedKey{}, err
	}
	return keywrap.WrappedKey{Ref: refOf(fk), Ciphertext: ct}, nil
}

// Unwrap reverses Wrap. A wrong AAD or tampering is keywrap.ErrUnwrap.
func (k *Keyring) Unwrap(_ context.Context, w keywrap.WrappedKey, aad []byte) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	fk, err := k.find(w.Ref, algAES256)
	if err != nil {
		return nil, err
	}
	dek, err := aead.OpenWithKey(fk.Secret, w.Ciphertext, wrapAAD(w.Ref, aad))
	if err != nil {
		return nil, keywrap.ErrUnwrap
	}
	return dek, nil
}

// Sign signs message with the Ed25519 key ref (pure Ed25519).
func (k *Keyring) Sign(_ context.Context, ref keywrap.KeyRef, message []byte) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	fk, err := k.find(ref, algEd25519)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(ed25519.NewKeyFromSeed(fk.Secret), message), nil
}

// Public returns the ed25519.PublicKey of a signing key.
func (k *Keyring) Public(_ context.Context, ref keywrap.KeyRef) (crypto.PublicKey, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	fk, err := k.find(ref, algEd25519)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(fk.Secret).Public(), nil
}

// MAC returns HMAC-SHA-256(key, frame(purpose) ‖ data) with the mac key ref. The purpose label separates uses
// of the one workspace MAC key (pseudonym lookup, cursor sealing, step-up challenges) and must not be empty.
func (k *Keyring) MAC(_ context.Context, ref keywrap.KeyRef, purpose string, data []byte) ([]byte, error) {
	if purpose == "" {
		return nil, errors.New("localfile: MAC purpose label is empty")
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	fk, err := k.find(ref, algHMAC)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, fk.Secret)
	m.Write(binary.BigEndian.AppendUint32(nil, uint32(len(purpose)))) //nolint:gosec // short label
	m.Write([]byte(purpose))
	m.Write(data)
	return m.Sum(nil), nil
}

// Current returns the newest version of the workspace's key for purpose. keywrap.ErrNotFound if there is none,
// keywrap.ErrDisabled if the workspace's keys are disabled.
func (k *Keyring) Current(_ context.Context, workspace keywrap.WorkspaceID, purpose keywrap.Purpose) (keywrap.KeyRef, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.f.disabled(workspace) {
		return keywrap.KeyRef{}, fmt.Errorf("%w: workspace %s", keywrap.ErrDisabled, workspace)
	}
	fk, ok := k.current(workspace, purpose)
	if !ok {
		return keywrap.KeyRef{}, fmt.Errorf("%w: no %s key for workspace %s", keywrap.ErrNotFound, purpose, workspace)
	}
	if fk.State != stateActive {
		return keywrap.KeyRef{}, fmt.Errorf("%w: workspace %s", keywrap.ErrDisabled, workspace)
	}
	return refOf(fk), nil
}

func (k *Keyring) current(workspace keywrap.WorkspaceID, purpose keywrap.Purpose) (fileKey, bool) {
	var best fileKey
	found := false
	for _, fk := range k.f.Keys {
		if fk.Workspace == workspace && fk.Purpose == purpose && (!found || fk.Version > best.Version) {
			best, found = fk, true
		}
	}
	return best, found
}

// Rotate adds a new version of the workspace's key for purpose and makes it current; the first call creates
// version 1. Old versions stay for Unwrap and verification until Prune removes them.
func (k *Keyring) Rotate(_ context.Context, workspace keywrap.WorkspaceID, purpose keywrap.Purpose) (keywrap.KeyRef, error) {
	alg, ok := algFor(purpose)
	if !ok || workspace == "" {
		return keywrap.KeyRef{}, fmt.Errorf("%w: purpose %q", keywrap.ErrUnsupported, purpose)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.f.disabled(workspace) {
		return keywrap.KeyRef{}, fmt.Errorf("%w: workspace %s", keywrap.ErrDisabled, workspace)
	}
	prev, exists := k.current(workspace, purpose)
	nk := fileKey{Workspace: workspace, Purpose: purpose, Version: 1, Alg: alg, State: stateActive, Created: time.Now().UTC()}
	if exists {
		if prev.State != stateActive {
			return keywrap.KeyRef{}, fmt.Errorf("%w: workspace %s", keywrap.ErrDisabled, workspace)
		}
		nk.KeyID, nk.Version = prev.KeyID, prev.Version+1
	} else {
		id, err := newKeyID()
		if err != nil {
			return keywrap.KeyRef{}, err
		}
		nk.KeyID = id
	}
	nk.Secret = make([]byte, 32)
	if _, err := rand.Read(nk.Secret); err != nil {
		return keywrap.KeyRef{}, err
	}
	next := k.f.clone()
	next.Keys = append(next.Keys, nk)
	if err := k.commit(next); err != nil {
		return keywrap.KeyRef{}, err
	}
	return refOf(nk), nil
}

// Disable makes every key of the workspace unusable at once (crypto-shredding). It is sticky: the workspace can't use or
// create keys in this keyring again, for any purpose. It is not reversible through this API.
func (k *Keyring) Disable(_ context.Context, workspace keywrap.WorkspaceID) error {
	if workspace == "" {
		return errors.New("localfile: empty workspace")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.commit(k.clonedDisabled(workspace))
}

// ScheduleDestroy deletes every key of the workspace at once (a local backend has no waiting period) and keeps the
// workspace disabled, as Disable does. Destroyed key bytes may remain in freed disk blocks and in memory until reuse;
// the threat model doesn't rely on erasure (11 Key hierarchy).
func (k *Keyring) ScheduleDestroy(_ context.Context, workspace keywrap.WorkspaceID, _ time.Duration) error {
	if workspace == "" {
		return errors.New("localfile: empty workspace")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	next := file{V: k.f.V, Disabled: slices.Clone(k.f.Disabled)}
	next.disable(workspace)
	for _, fk := range k.f.Keys {
		if fk.Workspace != workspace {
			next.Keys = append(next.Keys, fk)
		}
	}
	if next.Keys == nil {
		next.Keys = []fileKey{}
	}
	if err := k.removeLeftovers(); err != nil {
		return err
	}
	return k.commit(next)
}

// Prune removes every version of the workspace's key for purpose except the current one and returns the removed
// references. The caller first proves nothing still uses them (no row wrapped under an old data key, no token or
// grant still verifiable only with an old signing key).
func (k *Keyring) Prune(_ context.Context, workspace keywrap.WorkspaceID, purpose keywrap.Purpose) ([]keywrap.KeyRef, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	cur, ok := k.current(workspace, purpose)
	if !ok {
		return nil, nil
	}
	var removed []keywrap.KeyRef
	next := file{V: k.f.V, Keys: []fileKey{}, Disabled: slices.Clone(k.f.Disabled)}
	for _, fk := range k.f.Keys {
		if fk.Workspace == workspace && fk.Purpose == purpose && fk.Version != cur.Version {
			removed = append(removed, refOf(fk))
			continue
		}
		next.Keys = append(next.Keys, fk)
	}
	if err := k.removeLeftovers(); err != nil {
		return nil, err
	}
	if len(removed) == 0 {
		return nil, nil
	}
	if err := k.commit(next); err != nil {
		return nil, err
	}
	return removed, nil
}

// Retire removes the given versions of the workspace's key for purpose, in one change of the file. It refuses the
// current version, and a version the keyring doesn't hold, and then removes none. As with Prune, the caller first proves
// nothing still needs them (ADR-0046: no stored key wrapped under an old root version, and no backup within its
// retention that holds one). Without versions it only removes what an interrupted change left beside the file.
func (k *Keyring) Retire(_ context.Context, workspace keywrap.WorkspaceID, purpose keywrap.Purpose, versions []uint32) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(versions) == 0 {
		return k.removeLeftovers()
	}
	cur, ok := k.current(workspace, purpose)
	if !ok {
		return fmt.Errorf("%w: %s %s", keywrap.ErrNotFound, workspace, purpose)
	}
	next := file{V: k.f.V, Keys: []fileKey{}, Disabled: slices.Clone(k.f.Disabled)}
	removed := 0
	for _, fk := range k.f.Keys {
		if fk.Workspace == workspace && fk.Purpose == purpose && slices.Contains(versions, fk.Version) {
			if fk.Version == cur.Version {
				return fmt.Errorf("localfile: %s v%d is the current version; it can't be retired", purpose, fk.Version)
			}
			removed++
			continue
		}
		next.Keys = append(next.Keys, fk)
	}
	if removed != len(slices.Compact(slices.Sorted(slices.Values(versions)))) {
		return fmt.Errorf("%w: a version of %s %s to retire is not in the keyring", keywrap.ErrNotFound, workspace, purpose)
	}
	if err := k.removeLeftovers(); err != nil {
		return err
	}
	return k.commit(next)
}

// removeLeftovers removes the siblings that replace writes and an interrupted process leaves, whole or half-written: they
// hold every key the keyring had then. A change that removes keys calls it before it writes, so that one that fails can
// be repeated. It goes by their names alone and never opens one, so a link is removed and not followed. Called with mu
// held, and by a process that holds the writer lock (Lock) or is the only one to change the keyring.
func (k *Keyring) removeLeftovers() error {
	dir := filepath.Dir(k.path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("localfile: look for interrupted replacements: %w", err)
	}
	for _, e := range entries {
		rest, ours := strings.CutPrefix(e.Name(), filepath.Base(k.path)+".")
		suffix, tmp := strings.CutSuffix(rest, ".tmp")
		if b, err := hex.DecodeString(suffix); !ours || !tmp || err != nil || len(b) != tmpSuffixLen {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("localfile: remove an interrupted replacement: %w", err)
		}
	}
	return syncDir(dir) // also when none is left: an earlier removal may not have been flushed
}

// DestroyOthers implements keywrap.VersionDestroyer. As with ScheduleDestroy, the bytes may stay in freed disk blocks and
// in memory until reuse. A process that died while it replaced the keyring can have left a file with the older keys
// beside it; that goes too, or nothing is confirmed.
func (k *Keyring) DestroyOthers(_ context.Context, keep keywrap.KeyRef) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	next := file{V: k.f.V, Keys: []fileKey{}, Disabled: slices.Clone(k.f.Disabled)}
	kept := false
	for _, fk := range k.f.Keys {
		if fk.Workspace == keep.Workspace && fk.Purpose == keep.Purpose {
			if refOf(fk) != keep {
				continue
			}
			kept = true
		}
		next.Keys = append(next.Keys, fk)
	}
	if !kept {
		return fmt.Errorf("%w: %s is not in the keyring", keywrap.ErrNotFound, describe(keep))
	}
	if err := k.removeLeftovers(); err != nil {
		return err
	}
	if len(next.Keys) == len(k.f.Keys) {
		return nil
	}
	return k.commit(next)
}

// Version is one key version of the keyring and when it was made.
type Version struct {
	Ref     keywrap.KeyRef
	Created time.Time
}

// History returns every version of the workspace's key for purpose with its creation time, oldest first. A version
// stopped being current when the next one was made.
func (k *Keyring) History(workspace keywrap.WorkspaceID, purpose keywrap.Purpose) []Version {
	k.mu.RLock()
	defer k.mu.RUnlock()
	var out []Version
	for _, fk := range k.f.Keys {
		if fk.Workspace == workspace && fk.Purpose == purpose {
			out = append(out, Version{Ref: refOf(fk), Created: fk.Created})
		}
	}
	slices.SortFunc(out, func(a, b Version) int { return int(a.Ref.Version) - int(b.Ref.Version) })
	return out
}

// clonedDisabled returns a copy of the keyring with every key of workspace disabled and the workspace recorded as
// disabled. Called with mu held.
func (k *Keyring) clonedDisabled(workspace keywrap.WorkspaceID) file {
	next := k.f.clone()
	for i := range next.Keys {
		if next.Keys[i].Workspace == workspace {
			next.Keys[i].State = stateDisabled
		}
	}
	next.disable(workspace)
	return next
}

// Versions returns every key reference of the workspace and purpose in the keyring, oldest first.
func (k *Keyring) Versions(workspace keywrap.WorkspaceID, purpose keywrap.Purpose) []keywrap.KeyRef {
	k.mu.RLock()
	defer k.mu.RUnlock()
	var out []keywrap.KeyRef
	for _, fk := range k.f.Keys {
		if fk.Workspace == workspace && fk.Purpose == purpose {
			out = append(out, refOf(fk))
		}
	}
	slices.SortFunc(out, func(a, b keywrap.KeyRef) int { return int(a.Version) - int(b.Version) })
	return out
}

func newKeyID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "key_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))[:26], nil
}

// commit writes next atomically and, on success, makes it the in-memory keyring. Called with mu held.
func (k *Keyring) commit(next file) error { return k.commitAs(next, k.seal) }

// commitAs is commit with the seal that the file has from now on, nil for none.
func (k *Keyring) commitAs(next file, s *seal) error {
	if err := k.checkSeal(); err != nil {
		return err
	}
	b, err := encode(next)
	if err != nil {
		return err
	}
	check := decode
	if s != nil {
		if b, err = s.encode(b); err != nil {
			return err
		}
		check = s.decode
	}
	if err := k.replace(b, check); err != nil {
		return err
	}
	k.f, k.seal = next, s
	return nil
}

// tmpSuffixLen is the length of the random part of a replacement's name, in bytes.
const tmpSuffixLen = 6

// replace writes b to a fresh 0600 sibling, flushes it, reads it back with check, renames it over the keyring and flushes the
// directory. On any error the old keyring is untouched and the sibling is removed.
func (k *Keyring) replace(b []byte, check func([]byte) (file, error)) (err error) {
	dir := filepath.Dir(k.path)
	suffix := make([]byte, tmpSuffixLen)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%x.tmp", k.path, suffix)
	fh, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // derived from the configured path
	if err != nil {
		return fmt.Errorf("localfile: the keyring can't be replaced here (%w); rotate offline where it is writable", err)
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	write := k.write
	if write == nil {
		write = (*os.File).Write
	}
	for off := 0; off < len(b); {
		n, werr := write(fh, b[off:])
		if werr != nil {
			_ = fh.Close()
			return fmt.Errorf("localfile: write keyring: %w", werr)
		}
		if n <= 0 {
			_ = fh.Close()
			return errors.New("localfile: keyring write made no progress")
		}
		off += n
	}
	if err = fh.Sync(); err != nil {
		_ = fh.Close()
		return fmt.Errorf("localfile: flush keyring: %w", err)
	}
	if err = fh.Close(); err != nil {
		return fmt.Errorf("localfile: close keyring: %w", err)
	}
	back, err := os.ReadFile(tmp) //nolint:gosec // our own temp file
	if err != nil {
		return fmt.Errorf("localfile: read back keyring: %w", err)
	}
	if !bytes.Equal(back, b) {
		return errors.New("localfile: keyring read back differs from what was written; keeping the old keyring")
	}
	if _, err = check(back); err != nil {
		return err
	}
	if k.beforeRename != nil {
		if err = k.beforeRename(); err != nil {
			return err
		}
	}
	if err = os.Rename(tmp, k.path); err != nil {
		return fmt.Errorf("localfile: the keyring can't be replaced here (%w); rotate offline where it is writable", err)
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // the keyring's directory
	if err != nil {
		return fmt.Errorf("localfile: open directory: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, os.ErrInvalid) {
		return fmt.Errorf("localfile: flush directory: %w", err)
	}
	return nil
}
