// Package hostenv finds the environment file an install wrote for a host-side binary, so its commands work on the
// host without sourcing that file first (16 Install). deploy/install.sh (binary mode) links the gateway's and the
// broker's env files into a well-known directory: /etc/kelso when it installs as root, else
// $XDG_CONFIG_HOME/kelso-host (~/.config/kelso-host); KELSO_HOST_ENV_DIR names another one.
//
// The file decides which state directory a host command uses, so it is trusted only when the directory, the file
// and, for a link, the file it points to and that file's directory are owned by this user or root and writable by
// no one else; anything else is refused with an error that names the path.
//
// Syntax: the subset of systemd's EnvironmentFile that the installer writes and people write by hand. One
// KEY=value per line; blank lines and lines starting with # or ; are skipped; an optional "export " prefix (sh) is
// dropped; a value in single quotes is taken as is; a value in double quotes takes the escapes \" \\ \$ and \`;
// an unquoted value is used as written, without surrounding spaces, and may not hold " #" (a trailing comment,
// which sh drops and systemd keeps). Quotes never end up in the value. Line
// continuations and variable expansion are refused rather than guessed at. Only KELSO_* variables are read, and those
// with which a sealed keyring is opened (sealVars): without them a host command couldn't open what the service opens. A variable
// already set in the environment wins.
package hostenv

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// DirVar names the directory that holds the env files, instead of the default ones.
const DirVar = "KELSO_HOST_ENV_DIR"

// SharedDir is the directory a root install links the env files into.
const SharedDir = "/etc/kelso"

// sharedDir is SharedDir; tests point it elsewhere.
var sharedDir = SharedDir

// credentialVars are Amazon's variables for one access key. They only work together.
var credentialVars = []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"}

// sealVars are the other variables that Parse keeps besides KELSO_*.
var sealVars = append([]string{"AWS_ENDPOINT_URL_KMS"}, credentialVars...)

// maxFile bounds an env file.
const maxFile = 64 << 10

// Found is what Load found.
type Found struct {
	// Path is the file read, "" when none was.
	Path string
	// Note, when set, says why a file in SharedDir was passed over: it belongs to an install this user can't read
	// (a root install, read by root and the service's user). The caller shows it when it then finds no state.
	Note string
}

// Dirs returns the directories searched for the env files, in order.
func Dirs(getenv func(string) string) []string {
	if d := getenv(DirVar); d != "" {
		return []string{d}
	}
	var out []string
	if d, err := os.UserConfigDir(); err == nil {
		out = append(out, filepath.Join(d, "kelso-host"))
	}
	return append(out, sharedDir)
}

// Load finds name (gateway.env or broker.env) in Dirs and sets the variables it holds (Parse) that are not set
// already. A file in the shared directory that this user may not read is passed over with a Note; any other file
// that exists but can't be read or trusted is an error that names it.
func Load(name string, getenv func(string) string, setenv func(string, string) error) (Found, error) {
	var out Found
	for _, dir := range Dirs(getenv) {
		path := filepath.Join(dir, name)
		shared := dir == sharedDir && getenv(DirVar) == ""
		b, err := readTrusted(dir, path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if shared && errors.Is(err, fs.ErrPermission) {
			out.Note = fmt.Sprintf("%s belongs to an install this user can't read; run the command as root or as the service's user to use it", path)
			continue
		}
		if err != nil {
			return Found{Path: path}, fmt.Errorf("%s, the install's environment: %w", path, err)
		}
		vars, err := Parse(b)
		if err != nil {
			return Found{Path: path}, fmt.Errorf("%s: %w", path, err)
		}
		if slices.ContainsFunc(credentialVars, func(k string) bool { return getenv(k) != "" }) {
			for _, k := range credentialVars { // never a key of the caller's with a token of the file's
				delete(vars, k)
			}
		}
		for k, v := range vars {
			if getenv(k) == "" {
				if err := setenv(k, v); err != nil {
					return Found{Path: path}, err
				}
			}
		}
		return Found{Path: path}, nil
	}
	return out, nil
}

// readTrusted reads path in dir after checking that dir, the file and (for a link) its target are trusted.
func readTrusted(dir, path string) ([]byte, error) {
	if _, err := os.Lstat(path); err != nil {
		return nil, err
	}
	if err := trusted(dir, true); err != nil {
		return nil, err
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	if err := trusted(target, false); err != nil {
		return nil, err
	}
	if target != path {
		if err := trusted(filepath.Dir(target), true); err != nil {
			return nil, err
		}
	}
	f, err := os.Open(target)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFile {
		return nil, errors.New("too large")
	}
	return b, nil
}

// errUntrusted reports a path someone other than this user or root could have written.
var errUntrusted = errors.New("not trusted")

// Parse reads the lines of an env file (see the package documentation). Only KELSO_* keys and sealVars are kept.
func Parse(b []byte) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if !ok || !validKey(k) {
			return nil, fmt.Errorf("line %d is not KEY=value", n)
		}
		v, err := value(strings.TrimSpace(v))
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if strings.HasPrefix(k, "KELSO_") || slices.Contains(sealVars, k) {
			out[k] = v
		}
	}
	return out, sc.Err()
}

func value(v string) (string, error) {
	switch {
	case strings.HasPrefix(v, "'"):
		if len(v) < 2 || !strings.HasSuffix(v, "'") || strings.Contains(v[1:len(v)-1], "'") {
			return "", errors.New("unbalanced quotes")
		}
		return v[1 : len(v)-1], nil
	case strings.HasPrefix(v, `"`):
		var sb strings.Builder
		for i := 1; i < len(v); i++ {
			c := v[i]
			switch {
			case c == '\\' && i+1 < len(v) && strings.IndexByte("\"\\$`", v[i+1]) >= 0:
				sb.WriteByte(v[i+1])
				i++
			case c == '\\':
				return "", errors.New("an escape other than \\\" \\\\ \\$ \\` (not supported)")
			case c == '$' || c == '`':
				return "", errors.New("expansion in a double-quoted value (not supported; use single quotes)")
			case c == '"':
				if i != len(v)-1 {
					return "", errors.New("text after the closing quote")
				}
				return sb.String(), nil
			default:
				sb.WriteByte(c)
			}
		}
		return "", errors.New("unbalanced quotes")
	case strings.HasSuffix(v, `\`):
		return "", errors.New("a line continuation (not supported)")
	case strings.ContainsAny(v, "$`\"'"):
		return "", errors.New("quotes or expansion inside an unquoted value (not supported; quote the whole value)")
	case strings.Contains(v, " #") || strings.Contains(v, "\t#"):
		// sh drops " # …" as a comment, systemd keeps it in the value: refused rather than read one way.
		return "", errors.New("a # after a space in an unquoted value (sh reads a comment, systemd a value; quote the value or drop the comment)")
	}
	return v, nil
}

func validKey(k string) bool {
	if k == "" {
		return false
	}
	for i, c := range k {
		if c != '_' && (c < 'A' || c > 'Z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}
