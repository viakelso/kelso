// Package config keeps the CLI's state in one directory ($KELSO_CONFIG_DIR, else the user config dir + "kelso"):
//
//   - config.json: the gateway URL, the gateway identity pinned at login (its kelso-gw: fingerprint; ADR-0025), and
//     broker pins made after comparing a short authentication string;
//   - tokens.json: the refresh token and the access tokens (never printed);
//   - notice.json: when the CLI last looked for a notice to its person, and what it told;
//   - audit.json: the last audit log checkpoint the CLI verified, which every later checkpoint must extend
//     (AuditState);
//   - the DPoP key, in the OS keychain where available, else dpop-key.pem (see KeychainKeystore for what the keychain
//     does and doesn't protect against).
//
// Files are written 0600 in a 0700 directory. A file other users can read is refused, as is a token or config file
// that is a symlink, because the CLI would otherwise trust whatever it points to.
package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"viakelso.com/kelso/pkg/tlog"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/seal"
)

// File names in the config directory.
const (
	ConfigFile = "config.json"
	TokensFile = "tokens.json"
	AuditFile  = "audit.json"
	KeyFile    = "dpop-key.pem"
	lockFile   = "tokens.lock"
	auditLock  = "audit.lock"
	loginLock  = "login.lock"
)

// maxFile bounds every state file.
const maxFile = 1 << 20

// Config is config.json.
type Config struct {
	Gateway string `json:"gateway,omitempty"`
	// GatewayIdentity is the pinned gateway identity (gid) as a kelso-gw: fingerprint. Every connection to the
	// gateway checks that its TLS key is bound to this identity (or to a successor on a verified chain).
	GatewayIdentity string `json:"gateway_identity,omitempty"`
	// TLSBindingOnly: the gateway's certificate is not validated against a CA (self-signed install); the TLS
	// binding signed by the pinned identity alone authenticates it. Set only by an explicit login flag.
	TLSBindingOnly bool `json:"tls_binding_only,omitempty"`
	// LegacySPKI is the TLS key hash an earlier CLI pinned (before ADR-0025). The next login accepts the gateway's
	// identity on first use only if the gateway still presents this key, then drops it.
	LegacySPKI string              `json:"gateway_spki,omitempty"`
	ClientID   string              `json:"client_id,omitempty"`
	Pins       map[string]seal.Pin `json:"broker_pins,omitempty"`
	// AuditOrigin and AuditKeys are the workspace's audit log origin and log keys, each with the window of checkpoint
	// sizes it may sign, pinned from discovery (audit_origin, public_keys.audit_log) over the identity-verified
	// connection at login (12 Verification). Checkpoints are verified only against them.
	AuditOrigin string        `json:"audit_origin,omitempty"`
	AuditKeys   []tlog.KeyPin `json:"audit_keys,omitempty"`
}

// AuditState is audit.json: what the CLI last verified of one audit log.
type AuditState struct {
	// Origin is the log the state is for; a state for another origin is ignored.
	Origin string `json:"origin"`
	// Checkpoint is the last checkpoint verified (signed note): it opened under the pinned keys and every later one
	// was proven consistent with it. A checkpoint that doesn't extend it is a fork or a rollback.
	Checkpoint string `json:"checkpoint,omitempty"`
	// Verified is where `kelso audit verify` last checked every entry, so the next run resumes there.
	Verified *AuditVerified `json:"verified,omitempty"`
}

// AuditVerified is the state of a log after its first Size entries were verified against a signed checkpoint of
// that size: the chain value after entry Size and the compact Merkle range of the tree of Size leaves.
type AuditVerified struct {
	Size     uint64   `json:"size"`
	Chain    []byte   `json:"chain"`
	Frontier [][]byte `json:"frontier"`
	// Redacted counts the entries among them whose bodies weren't checked, because the gateway redacted them for the
	// user: a run that resumes after them says so too.
	Redacted uint64 `json:"redacted,omitempty"`
}

// ErrPermissions matches the error for a state file or directory other users can access (errors.Is).
var ErrPermissions = errors.New("config: readable by other users")

// permError names the file or directory other users can access and the chmod that fixes it.
type permError struct {
	path string
	dir  bool
}

func (e permError) Error() string {
	if e.dir {
		return fmt.Sprintf("config: the directory %s is accessible by other users; run chmod 700 on it", e.path)
	}
	return fmt.Sprintf("config: %s is readable by other users; run chmod 600 on it (and 700 on its directory)", e.path)
}

func (e permError) Is(target error) bool { return target == ErrPermissions }

// Dir returns the config directory.
func Dir(getenv func(string) string) (string, error) {
	if d := getenv("KELSO_CONFIG_DIR"); d != "" {
		return filepath.Clean(d), nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("config: no config directory: %w", err)
	}
	return filepath.Join(base, "kelso"), nil
}

// Store is the config directory.
type Store struct{ Dir string }

func (s Store) path(name string) string { return filepath.Join(s.Dir, name) }

// Load reads config.json; a missing file is an empty config.
func (s Store) Load() (*Config, error) {
	var c Config
	b, err := s.read(ConfigFile)
	if errors.Is(err, fs.ErrNotExist) {
		return &c, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, errors.New("config: config.json is not valid JSON")
	}
	return &c, nil
}

// Save writes config.json.
func (s Store) Save(c *Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return s.write(ConfigFile, append(b, '\n'))
}

// read reads a state file after checking it is a regular file only the user can access.
func (s Store) read(name string) ([]byte, error) {
	if err := s.checkDir(); err != nil {
		return nil, err
	}
	// Open without following a symlink, then check what was opened, so nothing can be swapped in between.
	f, err := openNoFollow(s.path(name))
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
			return nil, fmt.Errorf("config: %s is not a regular file", name)
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("config: %s is not a regular file", name)
	}
	if err := checkPrivate(fi, s.path(name)); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFile {
		return nil, fmt.Errorf("config: %s is too large", name)
	}
	return b, nil
}

// checkDir refuses a config directory other users can access (a missing one is fine: it is created 0700).
func (s Store) checkDir() error {
	di, err := os.Stat(s.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if !di.IsDir() {
		return errors.New("config: the config path is not a directory")
	}
	if err := checkPrivate(di, s.Dir); err != nil {
		return err
	}
	return nil
}

// checkPrivate checks the mode bits. On Windows it can't (ACLs, not mode bits) and relies on the user profile
// directory being private, which it is by default.
func checkPrivate(fi fs.FileInfo, path string) error {
	if runtime.GOOS == "windows" {
		return nil // ACLs, not mode bits; the user profile directory is private by default
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return permError{path: path, dir: fi.IsDir()}
	}
	return nil
}

// write replaces a state file atomically with mode 0600.
func (s Store) write(name string, b []byte) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := s.checkDir(); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.Dir, "."+name+".*")
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("config: %w", err)
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return fmt.Errorf("config: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("config: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return os.Rename(tmp, s.path(name))
}

// Remove deletes a state file; a missing file is not an error.
func (s Store) Remove(name string) error {
	if err := os.Remove(s.path(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// LoadAudit reads audit.json; a missing file is an empty state.
func (s Store) LoadAudit() (*AuditState, error) {
	var a AuditState
	b, err := s.read(AuditFile)
	if errors.Is(err, fs.ErrNotExist) {
		return &a, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, errors.New("config: audit.json is not valid JSON")
	}
	return &a, nil
}

// UpdateAudit loads audit.json, applies fn and saves the result, holding an exclusive lock on audit.lock across
// processes, so two commands never both advance the verified checkpoint from the same old one. When fn returns an
// error nothing is saved.
func (s Store) UpdateAudit(ctx context.Context, fn func(*AuditState) error) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	unlock, err := lock(ctx, s.path(auditLock))
	if err != nil {
		return err
	}
	defer unlock()
	a, err := s.LoadAudit()
	if err != nil {
		return err
	}
	if err := fn(a); err != nil {
		return err
	}
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	return s.write(AuditFile, append(b, '\n'))
}

// Tokens returns the token store backed by tokens.json.
func (s Store) Tokens() *TokenFile { return &TokenFile{s: s} }

// TokenFile is a kelso.TokenStore in tokens.json. Update holds an exclusive lock on tokens.lock across processes,
// so a `kelso mcp` and a `kelso` command never both use one refresh token.
type TokenFile struct{ s Store }

// Load reads the tokens.
func (t *TokenFile) Load(context.Context) (*kelso.Tokens, error) {
	b, err := t.s.read(TokensFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, kelso.ErrSignedOut
	}
	if err != nil {
		return nil, err
	}
	var tok kelso.Tokens
	if err := json.Unmarshal(b, &tok); err != nil {
		return nil, errors.New("config: tokens.json is not valid JSON")
	}
	return &tok, nil
}

// loginLockWait is how long a command waits for another one that puts a login into the same directory. That one may wait for a person.
const loginLockWait = 2 * time.Second

// ErrLoginBusy says that another command is putting a login into the directory.
var ErrLoginBusy = errors.New("config: another command is putting a login into this directory")

// LockLogin takes the directory for a command that puts a login into it, from its look at what is there until configuration, key and
// tokens are written: without it, two commands could leave the key of one beside the tokens of the other.
func (s Store) LockLogin(ctx context.Context) (func(), error) {
	short, cancel := context.WithTimeout(ctx, loginLockWait)
	defer cancel()
	unlock, err := Lock(short, s.path(loginLock))
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		return nil, ErrLoginBusy
	}
	return unlock, err
}

// Update loads, applies fn and saves under the cross-process lock. fn returning nil removes the file.
func (t *TokenFile) Update(ctx context.Context, fn func(*kelso.Tokens) (*kelso.Tokens, error)) error {
	if err := os.MkdirAll(t.s.Dir, 0o700); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	unlock, err := lock(ctx, t.s.path(lockFile))
	if err != nil {
		return err
	}
	defer unlock()
	cur, err := t.Load(ctx)
	if err != nil && !errors.Is(err, kelso.ErrSignedOut) {
		return err
	}
	next, err := fn(cur)
	if err != nil {
		return err
	}
	if next == nil {
		return t.s.Remove(TokensFile)
	}
	b, err := json.Marshal(next) //nolint:gosec // G117: this is the 0600 token file; tokens are meant to be stored here
	if err != nil {
		return err
	}
	return t.s.write(TokensFile, b)
}
