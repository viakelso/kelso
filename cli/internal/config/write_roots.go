package config

// Write roots: where the CLI and `kelso mcp` may write a downloaded file (25 Local paths).
//
// A download is written without a race against the local file system:
//
//  1. The target path is matched lexically against a write root, and the root is opened by its own path (its last
//     component never through a symlink).
//  2. The target directory is opened from the root's descriptor and only then checked: with
//     openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) on Linux, elsewhere by walking one component at a time with
//     O_NOFOLLOW | O_DIRECTORY. The opened directory (device and inode) is then checked against the kelso state
//     directory. No path string is resolved again after the check: every later step works on the descriptor.
//  3. The bytes go to a temporary file created in that directory with O_CREAT | O_EXCL | O_NOFOLLOW, mode 0600.
//  4. After the transfer the length is checked against Kelso-File-Size and the hash against the Repr-Digest trailer
//     (RFC 9530). A missing trailer fails closed with digest_missing.
//  5. The temporary file is moved into place with renameat2(RENAME_NOREPLACE), or linkat then unlinkat, so a file
//     created at the target meanwhile is never replaced. --force replaces an existing regular file, never a symlink.
//
// Any failure removes the temporary file: a cut transfer leaves nothing. Windows has no O_NOFOLLOW and reparse points
// need their own design, so there every local write is refused with file_refused, reason platform.
//
// The roots are the folder's downloads/ subdirectory (the folder is the working directory) and a kelso-owned private
// directory, mode 0700, under the user's cache directory.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	kelso "viakelso.com/kelso/sdk/go"
)

// Reasons a local path is refused (the detail of file_refused).
const (
	ReasonOutsideRoots = "outside_write_roots" // not under any write root
	ReasonStateDir     = "state_directory"     // inside the kelso config or state directory
	ReasonSymlink      = "symlink"             // a symlink in the path below the root, or at the target
	ReasonExists       = "exists"              // a file is at the target and --force wasn't given
	ReasonNotFound     = "not_found"           // a directory on the path doesn't exist
	ReasonNotRegular   = "not_regular"         // the target is a directory, device, socket or pipe
	ReasonName         = "name"                // the file name is not a plain name
	ReasonNotOwned     = "not_owned"           // a write root or the target directory belongs to another user
	ReasonPermissions  = "permissions"         // a write root or the target directory is writable by others (no sticky bit)
	ReasonPlatform     = "platform"            // local writes aren't supported on this platform (Windows)
	ReasonNoAPIAccess  = "no_api_access"       // kelso mcp: the login has no /v1 access to fetch a handle with
)

// Limits.
const (
	// MaxDownloadBytes bounds a download whose size the gateway didn't announce: the largest file cap
	// (brokerlocal's 100 MiB).
	MaxDownloadBytes = 100 << 20
	// MaxNameBytes bounds a file name, as most file systems do.
	MaxNameBytes = 255
	// maxDepth bounds the components walked below a root.
	maxDepth = 64
)

// Refused returns the file_refused problem for reason (exit 2).
func Refused(reason, msg string) *kelso.Problem {
	return &kelso.Problem{Code: string(problem.FileRefused), Status: http.StatusForbidden, Title: msg, Detail: reason}
}

// IsRefused reports whether err is file_refused, and its reason.
func IsRefused(err error) (string, bool) {
	var p *kelso.Problem
	if errors.As(err, &p) && p.Code == string(problem.FileRefused) {
		return p.Detail, true
	}
	return "", false
}

// CheckPlatform refuses local writes everywhere but the Unix systems this package builds and is checked on (Windows
// has no O_NOFOLLOW, and reparse points need their own design).
func CheckPlatform(goos string) error {
	switch goos {
	case "linux", "darwin", "freebsd", "openbsd", "netbsd", "dragonfly":
		return nil
	}
	return Refused(ReasonPlatform, "kelso can't write downloaded files on "+goos+"; use the handle (deliver handle) instead")
}

// WriteRoots are the directories the CLI may write downloads into, and the directories it never writes into.
type WriteRoots struct {
	// Roots are absolute, clean directories. Roots[0] is the default target (kelso mcp's deliver path, and
	// `kelso files fetch` without --out). A root that doesn't exist is created (mode 0700) when a download goes to it.
	Roots []string
	// Private are the roots that kelso owns: created and kept at mode 0700.
	Private map[string]bool
	// Forbidden are directories no download may be written into, nor below: the kelso config and state directory.
	Forbidden []string
}

// DefaultWriteRoots returns the default roots for a folder (the working directory): the folder's
// downloads/ subdirectory, then kelso's private download directory. The config directory is forbidden.
func DefaultWriteRoots(getenv func(string) string, folder string) (WriteRoots, error) {
	if !filepath.IsAbs(folder) {
		return WriteRoots{}, errors.New("config: the folder must be an absolute path")
	}
	priv, err := PrivateDownloadDir(getenv)
	if err != nil {
		return WriteRoots{}, err
	}
	state, err := Dir(getenv)
	if err != nil {
		return WriteRoots{}, err
	}
	forbidden := []string{state}
	if own := userConfigDir(getenv); own != "" && own != state {
		forbidden = append(forbidden, own) // the user's own kelso directory, also when KELSO_CONFIG_DIR points elsewhere
	}
	return WriteRoots{
		Roots:     []string{filepath.Join(filepath.Clean(folder), "downloads"), priv},
		Private:   map[string]bool{priv: true},
		Forbidden: forbidden,
	}, nil
}

// userConfigDir is the kelso directory under the user's config directory, from getenv (Dir without
// KELSO_CONFIG_DIR); "" when it can't be told.
func userConfigDir(getenv func(string) string) string {
	base := ""
	switch runtime.GOOS {
	case "darwin", "ios":
		if h := getenv("HOME"); h != "" {
			base = filepath.Join(h, "Library", "Application Support")
		}
	case "windows", "plan9":
		return ""
	default:
		if x := getenv("XDG_CONFIG_HOME"); x != "" && filepath.IsAbs(x) {
			base = x
		} else if h := getenv("HOME"); h != "" {
			base = filepath.Join(h, ".config")
		}
	}
	if base == "" || !filepath.IsAbs(base) {
		return ""
	}
	return filepath.Join(filepath.Clean(base), "kelso")
}

// PreferPrivate reports a folder whose downloads/ makes a poor default target: the file system root or the home
// directory (where a desktop MCP client often starts `kelso mcp`). The default then is kelso's private directory.
func PreferPrivate(getenv func(string) string, folder string) bool {
	folder = filepath.Clean(folder)
	if folder == string(filepath.Separator) {
		return true
	}
	h := getenv("HOME")
	return h != "" && filepath.Clean(h) == folder
}

// PrivateDownloadDir is kelso's own download directory under the user's cache directory ($XDG_CACHE_HOME or
// ~/.cache on Linux and BSD, ~/Library/Caches on macOS).
func PrivateDownloadDir(getenv func(string) string) (string, error) {
	base := ""
	switch runtime.GOOS {
	case "darwin", "ios":
		if h := getenv("HOME"); h != "" {
			base = filepath.Join(h, "Library", "Caches")
		}
	case "windows", "plan9":
		d, err := os.UserCacheDir()
		if err != nil {
			return "", fmt.Errorf("config: no cache directory: %w", err)
		}
		base = d
	default:
		if x := getenv("XDG_CACHE_HOME"); x != "" && filepath.IsAbs(x) {
			base = x
		} else if h := getenv("HOME"); h != "" {
			base = filepath.Join(h, ".cache")
		}
	}
	if base == "" || !filepath.IsAbs(base) {
		return "", errors.New("config: no cache directory (HOME is not set)")
	}
	return filepath.Join(filepath.Clean(base), "kelso", "downloads"), nil
}

// within reports whether p is root or below it, lexically, and the relative path.
func within(root, p string) (string, bool) {
	rel, err := filepath.Rel(root, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return rel, true
}

// candidates returns a root's spellings: as configured and with its symlinks resolved (the root is trusted; the
// target path never is resolved).
func candidates(root string) []string {
	out := []string{root}
	if r, err := filepath.EvalSymlinks(root); err == nil && r != root {
		out = append(out, r)
	}
	return out
}

// match finds the root out lies under. With several, the deepest wins.
func (w WriteRoots) match(out string) (root, rel string, ok bool) {
	best := -1
	for _, r := range w.Roots {
		for _, c := range candidates(r) {
			if x, in := within(c, out); in && len(c) > best {
				root, rel, ok, best = r, x, true, len(c)
			}
		}
	}
	return root, rel, ok
}

// forbiddenRoot reports a root that is itself inside, or is, a forbidden directory.
func (w WriteRoots) forbiddenRoot(root string) bool {
	for _, f := range w.Forbidden {
		for _, fc := range candidates(f) {
			for _, rc := range candidates(root) {
				if _, in := within(fc, rc); in {
					return true
				}
			}
		}
	}
	return false
}

// testHookBeforeOpen runs after the target path was matched to a root and before anything is opened (tests swap a
// directory for a symlink there).
var testHookBeforeOpen func()

// Open opens where a download to out goes. out is a path relative to folder or absolute. A path ending in a
// separator, or naming an existing directory, is a directory: the file's name comes from the service and is
// sanitised (SafeName). Anything else names the file itself, used as given. With force an existing regular file at
// the target is replaced; without it, or for a symlink, the target is refused.
//
// Every refusal is file_refused (exit 2) with its reason as the detail.
func (w WriteRoots) Open(folder, out string, force bool) (*Target, error) {
	if err := CheckPlatform(runtime.GOOS); err != nil {
		return nil, err
	}
	if out == "" {
		if len(w.Roots) == 0 {
			return nil, Refused(ReasonOutsideRoots, "no write root is configured")
		}
		out = w.Roots[0] + string(filepath.Separator)
	}
	if strings.ContainsRune(out, 0) {
		return nil, Refused(ReasonName, "the path contains a NUL byte")
	}
	for _, p := range strings.Split(filepath.ToSlash(out), "/") {
		if p == ".." {
			// Cleaned lexically, a/link/../x would be a/x where the kernel goes through link: refused instead.
			return nil, Refused(ReasonName, "the path has a .. component; give the directory directly")
		}
	}
	dirOnly := strings.HasSuffix(out, string(filepath.Separator)) || strings.HasSuffix(out, "/")
	if !filepath.IsAbs(out) {
		out = filepath.Join(folder, out)
	}
	out = filepath.Clean(out)
	root, rel, ok := w.match(out)
	if !ok {
		return nil, Refused(ReasonOutsideRoots, "the path is outside the write roots ("+strings.Join(w.Roots, ", ")+")")
	}
	if w.forbiddenRoot(root) {
		return nil, Refused(ReasonStateDir, "the write root is inside the kelso config or state directory")
	}
	parts := []string{}
	if rel != "." {
		parts = strings.Split(rel, string(filepath.Separator))
	}
	if len(parts) > maxDepth {
		return nil, Refused(ReasonName, "the path is too deep")
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, Refused(ReasonName, "the path has an empty, . or .. component")
		}
	}
	if testHookBeforeOpen != nil {
		testHookBeforeOpen()
	}
	rootDir, err := openRoot(root, w.Private[root])
	if err != nil {
		return nil, err
	}
	defer rootDir.Close()

	if err := checkOwner(rootDir, "the write root"); err != nil {
		return nil, err
	}
	t := &Target{force: force}
	var dirParts []string
	switch {
	case len(parts) == 0:
		dirParts = nil
		t.unique = !force
	case dirOnly:
		dirParts = parts
		t.unique = !force
	default:
		// The last component is a directory (the service names the file) or the file's own name.
		parent, err := openBeneath(rootDir, parts[:len(parts)-1])
		if err != nil {
			return nil, err
		}
		last := parts[len(parts)-1]
		kind, err := statAt(parent, last)
		switch {
		case errors.Is(err, os.ErrNotExist):
			kind = kindNone
		case err != nil:
			_ = parent.Close()
			return nil, fmt.Errorf("config: %w", err)
		}
		switch kind {
		case kindDir:
			d, err := openBeneath(parent, []string{last})
			_ = parent.Close()
			if err != nil {
				return nil, err
			}
			t.dir, t.unique = d, !force
		case kindNone, kindRegular:
			t.dir, t.name = parent, last
		case kindSymlink:
			_ = parent.Close()
			return nil, Refused(ReasonSymlink, "the target is a symlink")
		default:
			_ = parent.Close()
			return nil, Refused(ReasonNotRegular, "the target is not a regular file")
		}
	}
	if t.dir == nil {
		if t.dir, err = openBeneath(rootDir, dirParts); err != nil {
			return nil, err
		}
	}
	t.dirPath = filepath.Join(append([]string{root}, parts...)...)
	if t.name != "" {
		t.dirPath = filepath.Dir(t.dirPath)
	}
	if err := w.checkForbidden(t.dir, rootDir); err != nil {
		_ = t.dir.Close()
		return nil, err
	}
	if err := checkOwner(t.dir, "the target directory"); err != nil {
		_ = t.dir.Close()
		return nil, err
	}
	sweepStale(t.dir)
	if t.name != "" {
		if err := t.checkExisting(t.name); err != nil {
			_ = t.dir.Close()
			return nil, err
		}
	}
	return t, nil
}

// checkForbidden walks from the opened directory up to the root by "..", comparing each directory's identity with
// the forbidden directories'. It fails closed: a walk that can't reach the root is refused.
func (w WriteRoots) checkForbidden(dir, root *os.File) error {
	var bad []fileID
	for _, f := range w.Forbidden {
		if st, err := os.Stat(f); err == nil {
			if id, ok := idOf(st); ok {
				bad = append(bad, id)
			}
		}
	}
	if len(bad) == 0 {
		return nil
	}
	unverified := Refused(ReasonStateDir, "kelso can't verify that the target is outside its config or state directory")
	rootID, err := idOfFile(root)
	if err != nil {
		return unverified
	}
	cur := dir
	release := func() {
		if cur != dir {
			_ = cur.Close()
		}
	}
	defer release()
	for range maxDepth + 1 {
		id, err := idOfFile(cur)
		if err != nil {
			return unverified
		}
		if slices.Contains(bad, id) {
			return Refused(ReasonStateDir, "the target is inside the kelso config or state directory")
		}
		if id == rootID {
			return nil
		}
		up, err := openParent(cur)
		if err != nil {
			return unverified
		}
		release()
		cur = up
	}
	return unverified
}

// Target is an opened destination: a directory descriptor and, when known, the file name in it.
type Target struct {
	dir     *os.File
	dirPath string // for display only; never resolved again
	name    string // "" until the service's name is known (out named a directory)
	force   bool
	unique  bool // a directory target: a taken name gets a free "name (2).ext" instead of a refusal
}

// maxUnique bounds the "name (n).ext" candidates tried for a directory target.
const maxUnique = 1000

// uniqueName is the n-th candidate for name: name itself, then "stem (n).ext", within MaxNameBytes.
func uniqueName(name string, n int) string {
	if n <= 1 {
		return name
	}
	ext := filepath.Ext(name)
	if ext == name || len(ext) > 16 {
		ext = ""
	}
	suffix := " (" + strconv.Itoa(n) + ")" + ext
	stem := strings.TrimSuffix(name, ext)
	for len(stem)+len(suffix) > MaxNameBytes {
		_, size := utf8.DecodeLastRuneInString(stem)
		stem = stem[:len(stem)-size]
	}
	return stem + suffix
}

// Close releases the directory. A Target is used for one download.
func (t *Target) Close() error {
	if t.dir == nil {
		return nil
	}
	err := t.dir.Close()
	t.dir = nil
	return err
}

// Dir is the target directory's path as given (for display).
func (t *Target) Dir() string { return t.dirPath }

// Name is the file name, "" until a directory target learned it from the response.
func (t *Target) Name() string { return t.name }

func (t *Target) checkExisting(name string) error {
	kind, err := statAt(t.dir, name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	switch {
	case kind == kindSymlink:
		return Refused(ReasonSymlink, "the target is a symlink")
	case kind != kindRegular:
		return Refused(ReasonNotRegular, "the target is not a regular file")
	case !t.force:
		return Refused(ReasonExists, "a file already exists at the target; --force replaces it")
	}
	return nil
}

// Saved is a download written to its place.
type Saved struct {
	Path        string
	Size        int64
	SHA256      [32]byte
	Type        string // the safe type the gateway sent
	Transformed bool   // the gateway screened and transformed a text file
	// Untrusted is the gateway's Kelso-Untrusted value: "injection" (the injection screen hit the text),
	// "unscreened" (binary content kelso didn't screen), "sensitive" (either, with a sign-in code, link or key that the
	// connection lets through), "" when it sent none.
	Untrusted string
}

// Kelso-Untrusted values (25 Content).
const (
	UntrustedInjection  = "injection"
	UntrustedUnscreened = "unscreened"
	UntrustedSensitive  = "sensitive"
)

// untrustedOf reads Kelso-Untrusted: a value this client doesn't know still marks the file, as "unscreened".
func untrustedOf(v string) string {
	switch v = strings.ToLower(strings.TrimSpace(v)); v {
	case "", UntrustedInjection, UntrustedUnscreened, UntrustedSensitive:
		return v
	}
	return UntrustedUnscreened
}

// SHA256Hex is the hash in lowercase hex.
func (s Saved) SHA256Hex() string { return hex.EncodeToString(s.SHA256[:]) }

// Receive writes a handle's response (status 200) to the target and moves it into place, then closes the target.
// handle names the file when the service's name sanitises to nothing. The response body is closed.
//
// A directory target never fails on a taken name: the file goes to the first free "name (n).ext" (with --force the
// name is replaced instead), so a fetch that already started, raised the taint and spent a handle attempt is not
// thrown away over a name. A file target (--out naming the file) is refused when taken, before the fetch.
//
// Failures: a body that ends with an error (a cut transfer) is transient (exit 7); a missing Repr-Digest trailer is
// digest_missing (exit 7); a length or hash that doesn't match is upstream_error. In every case the temporary file is
// removed and nothing is left at the target.
func (t *Target) Receive(resp *http.Response, handle string) (Saved, error) {
	defer resp.Body.Close()
	defer t.Close()
	if t.dir == nil {
		return Saved{}, errors.New("config: the target is closed")
	}
	size, err := fileSize(resp.Header.Get("Kelso-File-Size"))
	if err != nil {
		return Saved{}, err
	}
	safeType := ""
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err == nil {
		safeType = strings.ToLower(mt)
	}
	if t.name == "" {
		t.name = SafeName(DispositionName(resp.Header.Get("Content-Disposition")), safeType, handle)
		if t.force {
			if err := t.checkExisting(t.name); err != nil {
				return Saved{}, err
			}
		}
	}
	tmp, tmpName, err := createTemp(t.dir)
	if err != nil {
		return Saved{}, fmt.Errorf("config: create a temporary file: %w", err)
	}
	keep := false
	defer func() {
		if !keep {
			_ = tmp.Close()
			_ = unlinkAt(t.dir, tmpName)
		}
	}()
	limit := int64(MaxDownloadBytes)
	if size >= 0 {
		limit = size
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, limit+1))
	if err != nil {
		var we *os.PathError
		if errors.As(err, &we) {
			return Saved{}, fmt.Errorf("config: write the download: %w", err)
		}
		return Saved{}, cut("the transfer was cut; nothing was written")
	}
	switch {
	case n > limit:
		return Saved{}, mismatch("the gateway sent more bytes than the file's size")
	case size >= 0 && n != size:
		return Saved{}, mismatch("the gateway sent fewer bytes than the file's size")
	}
	if err := checkDigest(resp.Trailer.Get("Repr-Digest"), h); err != nil {
		return Saved{}, err
	}
	if err := tmp.Sync(); err != nil {
		return Saved{}, fmt.Errorf("config: write the download: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return Saved{}, fmt.Errorf("config: write the download: %w", err)
	}
	if err := t.commit(tmpName); err != nil {
		return Saved{}, err
	}
	keep = true
	_ = t.dir.Sync()
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return Saved{Path: filepath.Join(t.dirPath, t.name), Size: n, SHA256: sum, Type: safeType,
		Transformed: strings.EqualFold(resp.Header.Get("Kelso-Transformed"), "true"),
		Untrusted:   untrustedOf(resp.Header.Get("Kelso-Untrusted"))}, nil
}

// commit moves the temporary file to the target name: never replacing a file created meanwhile, and with force
// replacing only a regular file.
func (t *Target) commit(tmpName string) error {
	if t.force {
		if err := t.checkExisting(t.name); err != nil {
			return err
		}
		if err := renameAt(t.dir, tmpName, t.name); err != nil {
			return fmt.Errorf("config: move the download into place: %w", err)
		}
		return nil
	}
	tries := 1
	if t.unique {
		tries = maxUnique
	}
	for n := 1; n <= tries; n++ {
		name := uniqueName(t.name, n)
		err := renameNoReplace(t.dir, tmpName, name)
		if errors.Is(err, os.ErrExist) {
			continue // taken, possibly a moment ago: never replaced
		}
		if err != nil {
			return moveError(err)
		}
		t.name = name
		return nil
	}
	if t.unique {
		return Refused(ReasonExists, "no free name for the file in the target directory")
	}
	return Refused(ReasonExists, "a file appeared at the target during the transfer; it was not replaced")
}

// moveError names a failed move; a file system without hard links (exFAT, some network mounts) can't do the
// no-replace move where renameat2 isn't available.
func moveError(err error) error {
	if errors.Is(err, os.ErrPermission) || errors.Is(err, errNoLinks) {
		return fmt.Errorf("config: move the download into place: this file system can't move a file without "+
			"risking replacing another (no renameat2 and no hard links): %w", err)
	}
	return fmt.Errorf("config: move the download into place: %w", err)
}

func cut(msg string) error {
	return &kelso.Problem{Code: string(problem.Transient), Status: http.StatusServiceUnavailable, Title: msg,
		Detail: "the handle allows 3 attempts; fetch it again"}
}

func mismatch(msg string) error {
	return &kelso.Problem{Code: string(problem.UpstreamError), Status: http.StatusBadGateway, Title: msg}
}

func fileSize(v string) (int64, error) {
	if v == "" {
		return -1, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 || n > MaxDownloadBytes || strings.TrimSpace(v) != v || v[0] == '+' {
		return 0, mismatch("the gateway sent an invalid Kelso-File-Size")
	}
	return n, nil
}

// checkDigest compares the Repr-Digest trailer's sha-256 with the bytes received.
func checkDigest(v string, h hash.Hash) error {
	if strings.TrimSpace(v) == "" {
		return &kelso.Problem{Code: string(problem.DigestMissing), Status: http.StatusBadGateway,
			Title:  "the transfer ended without its Repr-Digest trailer; nothing was written",
			Detail: "a proxy or HTTP/1.1 intermediary between kelso and the gateway likely dropped the trailer"}
	}
	want, ok := ParseReprDigest(v)
	if !ok {
		return mismatch("the gateway sent a Repr-Digest without a valid sha-256")
	}
	if subtle.ConstantTimeCompare(want[:], h.Sum(nil)) != 1 {
		return mismatch("the file's bytes don't match its Repr-Digest; nothing was written")
	}
	return nil
}

// ParseReprDigest returns the sha-256 member of a Repr-Digest field value (RFC 9530; a structured-field dictionary
// of byte sequences, sha-256=:<base64>:). Other algorithms are ignored; a malformed member, or two sha-256 members,
// is not accepted.
func ParseReprDigest(v string) ([32]byte, bool) {
	var out [32]byte
	if len(v) > 4096 {
		return out, false
	}
	found := false
	for _, member := range strings.Split(v, ",") {
		member = strings.Trim(member, " \t")
		key, val, ok := strings.Cut(member, "=")
		if !ok {
			continue
		}
		if i := strings.IndexByte(val, ';'); i >= 0 {
			val = val[:i] // parameters
		}
		if strings.ToLower(key) != "sha-256" {
			continue
		}
		if found || len(val) < 2 || val[0] != ':' || val[len(val)-1] != ':' {
			return out, false
		}
		b, err := base64.StdEncoding.Strict().DecodeString(val[1 : len(val)-1])
		if err != nil || len(b) != len(out) {
			return out, false
		}
		copy(out[:], b)
		found = true
	}
	return out, found
}

// DispositionName returns the file name of a Content-Disposition value (filename* preferred, RFC 6266), or "".
// The name is untrusted: SafeName cleans it.
func DispositionName(v string) string {
	if v == "" || len(v) > 8192 {
		return ""
	}
	_, params, err := mime.ParseMediaType(v)
	if err != nil {
		return ""
	}
	return params["filename"] // mime decodes filename* into filename
}

// windowsReserved are device names Windows won't use as file names, whatever the extension.
var windowsReserved = map[string]bool{"CON": true, "PRN": true, "AUX": true, "NUL": true, "CONIN$": true, "CONOUT$": true,
	"COM0": true, "COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true, "COM6": true, "COM7": true,
	"COM8": true, "COM9": true, "LPT0": true, "LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true, "COM¹": true, "COM²": true, "COM³": true, "LPT¹": true,
	"LPT²": true, "LPT³": true}

// SafeName turns a service's file name into a plain name for a directory target (25 Local paths): path separators,
// "..", control, format (BiDi) and invalid UTF-8 characters, leading dots and Windows reserved names are removed,
// trailing dots and spaces trimmed, and the result kept within 255 bytes. An extension that disagrees with the safe
// type the gateway delivered is replaced by that type's (run.command delivered as text/plain becomes run.txt), so a
// name never chooses how the file opens; a name without an extension keeps none. A leading "-" gets a "_" before
// it, so the name never reads as an option. A name that cleans to nothing becomes download-<handle>.
func SafeName(name, safeType, handle string) string {
	name = strings.ToValidUTF8(name, "")
	var b strings.Builder
	for _, r := range name {
		if r == '/' || r == '\\' || r == 0 || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			r == utf8.RuneError || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			continue
		}
		b.WriteRune(r)
	}
	name = b.String()
	for strings.Contains(name, "..") {
		name = strings.ReplaceAll(name, "..", "")
	}
	name = strings.TrimLeft(name, ". \t")
	name = strings.TrimRight(name, ". \t")
	if stem, _, _ := strings.Cut(name, "."); windowsReserved[strings.ToUpper(strings.TrimRight(stem, " "))] {
		name = strings.TrimLeft(strings.TrimPrefix(name, stem), ". \t")
	}
	if strings.HasPrefix(name, "-") {
		name = "_" + name // a name never reads as an option in a command an agent builds
	}
	name = fixExtension(name, safeType)
	name = truncateName(name)
	if name == "" {
		name = "download"
		if validHandle(handle) {
			name += "-" + handle
		}
		if ext := canonicalExt(safeType); ext != "" && ext != ".bin" {
			name += ext
		}
	}
	return name
}

// validHandle reports a handle id of the gateway's shape (fh_ and 26 base32 characters).
func validHandle(h string) bool {
	if len(h) != 29 || !strings.HasPrefix(h, "fh_") {
		return false
	}
	for _, c := range h[3:] {
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

// ValidHandle reports whether h has the shape of a file handle id (fh_ and 26 base32 characters).
func ValidHandle(h string) bool { return validHandle(h) }

func truncateName(name string) string {
	if len(name) <= MaxNameBytes {
		return name
	}
	ext := filepath.Ext(name)
	if len(ext) > 16 {
		ext = ""
	}
	stem := strings.TrimSuffix(name, ext)
	max := MaxNameBytes - len(ext)
	for len(stem) > max {
		_, size := utf8.DecodeLastRuneInString(stem)
		stem = stem[:len(stem)-size]
	}
	return strings.TrimRight(stem, ". \t") + ext
}

// safeExts maps a safe type to the extensions that agree with it; the first is the one a disagreeing name gets.
var safeExts = map[string][]string{
	"text/plain":       {".txt", ".text", ".log", ".md", ".markdown", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".diff", ".patch"},
	"text/markdown":    {".md", ".markdown", ".txt"},
	"text/csv":         {".csv", ".txt"},
	"application/json": {".json", ".txt"},
	"application/xml":  {".xml", ".txt"},
	"text/xml":         {".xml", ".txt"},
	"application/pdf":  {".pdf"},
	"image/png":        {".png"},
	"image/jpeg":       {".jpg", ".jpeg"},
	"image/gif":        {".gif"},
	"image/webp":       {".webp"},
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document":   {".docx"},
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":         {".xlsx"},
	"application/vnd.openxmlformats-officedocument.presentationml.presentation": {".pptx"},
	"application/vnd.oasis.opendocument.text":                                   {".odt"},
	"application/vnd.oasis.opendocument.spreadsheet":                            {".ods"},
	"application/vnd.oasis.opendocument.presentation":                           {".odp"},
	"application/zip":             {".zip"},
	"application/gzip":            {".gz", ".tgz"},
	"application/x-tar":           {".tar"},
	"application/x-7z-compressed": {".7z"},
	"application/octet-stream":    {".bin"},
}

// sourceExts are the source and config file extensions the gateway reads as plain text (opruntime's sourceExts,
// 25 Output: inline), and ".sql": a file of a text type keeps one when its name is kept (a .py file was
// saved as .txt). None of them is a script a shell or browser runs when the file is opened (.sh, .js, .html, .ps1).
var sourceExts = []string{".sql", ".py", ".pyi", ".go", ".rs", ".java", ".kt", ".kts", ".scala", ".groovy", ".c",
	".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".cs", ".fs", ".rb", ".php", ".swift", ".m", ".mm", ".ts", ".mts",
	".cts", ".dart", ".lua", ".r", ".jl", ".ex", ".exs", ".erl", ".hrl", ".hs", ".ml", ".mli", ".clj", ".cljs",
	".elm", ".nim", ".zig", ".v", ".sv", ".vhd", ".proto", ".graphql", ".gql", ".tf", ".hcl", ".ini", ".cfg",
	".conf", ".properties", ".env", ".rst", ".adoc", ".tex", ".bib", ".diff", ".patch", ".srt", ".vtt",
	".gradle", ".cmake", ".mk", ".dockerfile", ".editorconfig", ".gitignore", ".gitattributes", ".lock"}

func extsFor(safeType string) []string {
	if e, ok := safeExts[safeType]; ok {
		if strings.HasPrefix(safeType, "text/plain") {
			return append(slices.Clip(e), sourceExts...)
		}
		return e
	}
	if strings.HasPrefix(safeType, "text/") {
		return append(slices.Clip(safeExts["text/plain"]), sourceExts...)
	}
	return safeExts["application/octet-stream"]
}

func canonicalExt(safeType string) string { return extsFor(safeType)[0] }

func fixExtension(name, safeType string) string {
	ext := filepath.Ext(name)
	if ext == "" || ext == name {
		return name
	}
	for _, e := range extsFor(safeType) {
		if strings.EqualFold(ext, e) {
			return name
		}
	}
	return strings.TrimSuffix(name, ext) + canonicalExt(safeType)
}

// tempName is a fresh name for the temporary file of a download.
func tempName() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return tempPrefix + hex.EncodeToString(b[:]) + tempSuffix, nil
}

// fileKind is what statAt found.
type fileKind int

const (
	kindNone fileKind = iota
	kindRegular
	kindDir
	kindSymlink
	kindOther
)

// fileID identifies a directory (device and inode).
type fileID struct{ dev, ino uint64 }

func idOfFile(f *os.File) (fileID, error) {
	st, err := f.Stat()
	if err != nil {
		return fileID{}, err
	}
	id, ok := idOf(st)
	if !ok {
		return fileID{}, errors.New("config: no file identity on this platform")
	}
	return id, nil
}
