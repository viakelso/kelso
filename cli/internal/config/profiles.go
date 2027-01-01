package config

// Profiles (docs/design/24-agent-interface.md What a profile is; ADR-0034): the user config directory holds
// config.toml (cli/internal/profile) and one self-contained state directory per profile under profiles/<name>/, each
// with the files of one login (config.json, tokens.json, audit.json, the key) plus profile.json
// (api/schemas/profile-dir.v1.json). KELSO_CONFIG_DIR may point at any one such directory.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"time"

	"github.com/zalando/go-keyring"
)

// Names in the user config directory and in a profile directory.
const (
	ProfilesDir = "profiles"     // the profile directories, one per profile name
	MetaFile    = "profile.json" // the file of a profile directory only
	migrateLock = "migrate.lock"
)

// UserDir is the user config directory ($XDG_CONFIG_HOME/kelso or the OS's user config directory + kelso), read from
// getenv so tests can move it. It ignores KELSO_CONFIG_DIR, which names one profile's directory.
func UserDir(getenv func(string) string) (string, error) {
	var base string
	switch runtime.GOOS {
	case "windows":
		base = getenv("APPDATA")
	case "darwin", "ios":
		if h := getenv("HOME"); h != "" {
			base = filepath.Join(h, "Library", "Application Support")
		}
	case "plan9":
		if h := getenv("home"); h != "" {
			base = filepath.Join(h, "lib")
		}
	default:
		base = getenv("XDG_CONFIG_HOME")
		if base != "" && !filepath.IsAbs(base) {
			base = ""
		}
		if base == "" {
			if h := getenv("HOME"); h != "" {
				base = filepath.Join(h, ".config")
			}
		}
	}
	if base == "" {
		return "", errors.New("config: no user config directory (set HOME, or KELSO_CONFIG_DIR)")
	}
	return filepath.Join(filepath.Clean(base), "kelso"), nil
}

// ProfileDir is the state directory of the profile name under the user config directory.
func ProfileDir(userDir, name string) string { return filepath.Join(userDir, ProfilesDir, name) }

// ReadPrivateFile reads a file that must be a regular file (a symlink refused) only the user can access, at most
// limit bytes.
func ReadPrivateFile(path string, limit int64) ([]byte, error) {
	f, err := openNoFollow(path)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
			return nil, fmt.Errorf("config: %s is not a regular file", path)
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("config: %s is not a regular file", path)
	}
	if err := checkPrivate(fi, path); err != nil {
		return nil, err
	}
	if di, err := os.Stat(filepath.Dir(path)); err == nil {
		if err := checkPrivate(di, filepath.Dir(path)); err != nil {
			return nil, err
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("config: %s is too large", path)
	}
	return b, nil
}

// WriteFileAtomic replaces path with b, mode 0600, in a 0700 directory it creates if needed.
func WriteFileAtomic(path string, b []byte) error {
	st := Store{Dir: filepath.Dir(path)}
	return st.write(filepath.Base(path), b)
}

// Lock takes an exclusive cross-process lock on path (created 0600) until the returned function runs.
func Lock(ctx context.Context, path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return lock(ctx, path)
}

// Meta is profile.json.
type Meta struct {
	Version int    `json:"version"`
	Name    string `json:"name,omitempty"`
	Kind    string `json:"kind"`
	// LoginID is a login profile's: new at every `kelso login`.
	LoginID string     `json:"login_id,omitempty"`
	Child   *ChildMeta `json:"child,omitempty"`
}

// ChildMeta is a child profile's mint state.
type ChildMeta struct {
	Parent string `json:"parent"`
	// Connections maps each connection as config.toml wrote it to the id it resolved to at the first mint.
	Connections map[string]string `json:"connections"`
	Session     *SessionMeta      `json:"session,omitempty"`
	// Own is set when the child has a login of its own, which a person confirmed, instead of a part of its parent's.
	Own *OwnLogin `json:"own,omitempty"`
}

// OwnLogin is what a person confirmed for a child's own login, besides ChildMeta.Connections.
type OwnLogin struct {
	Agent      string   `json:"agent"`
	Ops        []string `json:"ops,omitempty"` // as config.toml had them
	TTL        string   `json:"ttl,omitempty"`
	UntilEnded bool     `json:"until_ended,omitempty"`
}

// SessionMeta is a child profile's own work session.
type SessionMeta struct {
	WSID          string     `json:"wsid"`
	ParentLoginID string     `json:"parent_login_id"`
	CreatedAt     *time.Time `json:"created_at,omitempty"`
}

// Kinds of profile.
const (
	KindLogin = "login"
	KindChild = "child"
)

var (
	loginIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{22,64}$`)
	namePattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	wsidPattern    = regexp.MustCompile(`^ws_[a-z2-7]{26}$`)
	conPattern     = regexp.MustCompile(`^con_[A-Za-z0-9_-]{1,128}$`)
)

// validate checks what api/schemas/profile-dir.v1.json states (unknown members are refused by the decoder).
func (m *Meta) validate() error {
	bad := func(s string) error { return errors.New("config: profile.json: " + s) }
	if m.Version != 1 {
		return bad("version must be 1")
	}
	if m.Name != "" && !namePattern.MatchString(m.Name) {
		return bad("invalid name")
	}
	if m.LoginID != "" && !loginIDPattern.MatchString(m.LoginID) {
		return bad("invalid login_id")
	}
	switch m.Kind {
	case KindLogin:
		if m.Child != nil {
			return bad("a login profile has no child state")
		}
	case KindChild:
		if m.Child == nil || m.LoginID != "" {
			return bad("a child profile has child state and no login_id")
		}
		if !namePattern.MatchString(m.Child.Parent) || m.Child.Connections == nil {
			return bad("child: parent and connections are required")
		}
		for k, v := range m.Child.Connections {
			if k == "" || len(k) > 200 || !conPattern.MatchString(v) {
				return bad("child.connections: invalid entry")
			}
		}
		if s := m.Child.Session; s != nil && (!wsidPattern.MatchString(s.WSID) || !loginIDPattern.MatchString(s.ParentLoginID)) {
			return bad("child.session: invalid wsid or parent_login_id")
		}
	default:
		return bad("kind must be login or child")
	}
	return nil
}

// LoadMeta reads profile.json; a directory without one holds a legacy login and reads as a login profile (nil, nil).
func (s Store) LoadMeta() (*Meta, error) {
	b, err := s.read(MetaFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m Meta
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil {
		return nil, errors.New("config: profile.json is not valid: " + err.Error())
	}
	if err := m.validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// SaveMeta writes profile.json after validating it.
func (s Store) SaveMeta(m *Meta) error {
	if err := m.validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return s.write(MetaFile, append(b, '\n'))
}

// NewLoginID returns a new random login id (32 bytes, base64url).
func NewLoginID() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// legacyFiles are the state files of a login from before profiles, which the migration moves, in order; tokens last,
// so a half-done move never leaves tokens beside a missing key.
var legacyFiles = []string{ConfigFile, AuditFile, KeyFile, TokensFile}

// keyInKeychain reports whether legacy tokens at the user config directory's root have no key file beside them, so
// their key, if any, is in the keychain.
func keyInKeychain(userDir string) bool {
	_, terr := os.Lstat(filepath.Join(userDir, TokensFile))
	_, kerr := os.Lstat(filepath.Join(userDir, KeyFile))
	return terr == nil && errors.Is(kerr, fs.ErrNotExist)
}

// HasLegacyState reports whether the user config directory itself holds state files (a login from before profiles).
func HasLegacyState(userDir string) bool {
	for _, n := range legacyFiles {
		if _, err := os.Lstat(filepath.Join(userDir, n)); err == nil {
			return true
		}
	}
	return false
}

// Migrate moves a legacy login from the user config directory's root into profiles/<name>/ (ADR-0034: once, keeping
// the file formats). It is idempotent and resumable: each file moves only if the profile doesn't have it yet; a
// file left in both places stays where it is and is reported. The key in the OS keychain moves to the new
// directory's account. It returns the files it moved.
func Migrate(ctx context.Context, userDir, name string, getenv func(string) string) ([]string, error) {
	if !HasLegacyState(userDir) {
		return nil, nil
	}
	root := Store{Dir: userDir}
	if err := root.checkDir(); err != nil {
		return nil, err
	}
	unlock, err := lock(ctx, filepath.Join(userDir, migrateLock))
	if err != nil {
		return nil, err
	}
	defer unlock()
	dst := Store{Dir: ProfileDir(userDir, name)}
	if err := os.MkdirAll(dst.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := os.Chmod(filepath.Join(userDir, ProfilesDir), 0o700); err != nil { //nolint:gosec // G302: a directory, 0700
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := dst.checkDir(); err != nil {
		return nil, err
	}
	var moved, kept []string
	// The keychain entry first: it is named after the directory.
	if getenv("KELSO_KEYSTORE") != "file" {
		from, to := KeychainKeystore{Account: "dpop:" + userDir}, KeychainKeystore{Account: "dpop:" + dst.Dir}
		if k, err := from.Load(); err == nil {
			// The old entry is deleted only once the new one holds the same key: a keychain that fails to answer,
			// or a profile that already has another key, keeps the legacy key where it is.
			have, terr := to.Load()
			switch {
			case errors.Is(terr, fs.ErrNotExist):
				if err := to.Save(k); err != nil {
					return nil, err
				}
			case terr != nil:
				return nil, terr
			case have.Thumbprint() != k.Thumbprint():
				// Nothing moves: the legacy tokens are bound to the root's key, so they stay beside it.
				return nil, fmt.Errorf("config: the OS keychain holds different keys for %s and %s; kelso moved nothing, remove the one you don't use", userDir, dst.Dir)
			}
			if err := from.Delete(); err != nil {
				return nil, err
			}
			moved = append(moved, "keychain key")
		} else if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, keyring.ErrUnsupportedPlatform) && keyInKeychain(userDir) {
			// The keychain doesn't answer and the legacy tokens have no key file beside them: their key may be in the
			// keychain, and moving the tokens without it would lose the login.
			return nil, fmt.Errorf("config: the OS keychain did not answer (%w); kelso moved nothing, try again", err)
		}
	}
	for _, n := range legacyFiles {
		src := filepath.Join(userDir, n)
		fi, err := os.Lstat(src)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return moved, fmt.Errorf("config: %w", err)
		}
		if !fi.Mode().IsRegular() {
			return moved, fmt.Errorf("config: %s is not a regular file; move it by hand", src)
		}
		if _, err := os.Lstat(filepath.Join(dst.Dir, n)); err == nil {
			kept = append(kept, n)
			continue
		}
		if err := os.Rename(src, filepath.Join(dst.Dir, n)); err != nil {
			return moved, fmt.Errorf("config: %w", err)
		}
		moved = append(moved, n)
	}
	// The legacy lock files are not state.
	for _, n := range []string{lockFile, auditLock} {
		_ = os.Remove(filepath.Join(userDir, n))
	}
	if len(kept) > 0 {
		return moved, fmt.Errorf("config: %v are both in %s and in %s; kelso uses the profile's, remove the old ones", kept, userDir, dst.Dir)
	}
	return moved, nil
}
