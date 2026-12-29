package profile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Entry is a folder entry with its directory resolved at load (24 The user config file): Dir is the directory with
// symlinks followed and info its identity; an entry whose directory doesn't exist is inactive (info nil).
type Entry struct {
	Folder   *Folder
	Expanded string // the path as written with ~ and $HOME expanded, cleaned
	Dir      string // resolved; "" when inactive
	info     fs.FileInfo
}

// Active reports whether the entry's directory exists.
func (e Entry) Active() bool { return e.info != nil }

// expandHome expands a leading ~ or $HOME (nothing else expands) and requires an absolute path.
func expandHome(p, home string) (string, error) {
	switch {
	case p == "~" || p == "$HOME" || p == "${HOME}":
		p = home
	case strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`):
		p = filepath.Join(home, p[2:])
	case strings.HasPrefix(p, "$HOME/") || strings.HasPrefix(p, `$HOME\`):
		p = filepath.Join(home, p[6:])
	case strings.HasPrefix(p, "${HOME}/") || strings.HasPrefix(p, `${HOME}\`):
		p = filepath.Join(home, p[8:])
	}
	if strings.HasPrefix(p, "~") || strings.Contains(p, "$") && !filepath.IsAbs(p) {
		return "", errors.New("only ~ and $HOME expand")
	}
	if (strings.HasPrefix(p, "~") || strings.HasPrefix(p, "$HOME")) && home == "" {
		return "", errors.New("~ needs HOME")
	}
	if !filepath.IsAbs(p) {
		return "", errors.New("the path must be absolute (or start with ~ or $HOME)")
	}
	return filepath.Clean(p), nil
}

// ExpandHome expands a leading ~ or $HOME of a path in config.toml (nothing else expands); the result is absolute.
func ExpandHome(p, home string) (string, error) { return expandHome(p, home) }

func newEntry(f *Folder, home string) (Entry, error) {
	exp, err := expandHome(f.Path, home)
	if err != nil {
		return Entry{}, err
	}
	e := Entry{Folder: f, Expanded: exp}
	dir, err := filepath.EvalSymlinks(exp)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return e, nil // inactive
		}
		return Entry{}, err
	}
	fi, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return e, nil
		}
		return Entry{}, err
	}
	if !fi.IsDir() {
		return Entry{}, errors.New("not a directory")
	}
	e.Dir, e.info = dir, fi
	return e, nil
}

// ancestors returns p and its parents up to the root.
func ancestors(p string) []string {
	var out []string
	for {
		out = append(out, p)
		parent := filepath.Dir(p)
		if parent == p {
			return out
		}
		p = parent
	}
}

// matchResolved returns the entry of the nearest ancestor of the resolved directory dir (symlinks already
// followed) whose identity is an active entry's, or -1.
func matchResolved(entries []Entry, dir string) int {
	for _, a := range ancestors(dir) {
		fi, err := os.Stat(a)
		if err != nil {
			continue
		}
		for i, e := range entries {
			if e.info != nil && os.SameFile(fi, e.info) {
				return i
			}
		}
	}
	return -1
}

// matchLogical returns the entry the working directory as given (logical, e.g. $PWD) selects, reading the path as
// written: the nearest of its ancestors that is an entry's directory. An ancestor reached through no symlink is
// compared by identity; one at or below a symlink component only by the entry's path as written (expanded), since
// following the symlink would be the resolved location, not the logical one.
func matchLogical(entries []Entry, logical string) int {
	anc := ancestors(filepath.Clean(logical))
	// viaLink[i]: anc[i] is a symlink or lies below one.
	viaLink := make([]bool, len(anc))
	below := false
	for i := len(anc) - 1; i >= 0; i-- {
		if !below {
			if fi, err := os.Lstat(anc[i]); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				below = true
			}
		}
		viaLink[i] = below
	}
	for i, a := range anc {
		var fi fs.FileInfo
		if !viaLink[i] {
			fi, _ = os.Lstat(a)
		}
		for j, e := range entries {
			if e.info == nil {
				continue
			}
			if e.Expanded == a || fi != nil && fi.IsDir() && os.SameFile(fi, e.info) {
				return j
			}
		}
	}
	return -1
}

// FolderMatch is the folder entry that applies to a working directory.
type FolderMatch struct {
	Index   int    // into the entries; -1: none
	WorkDir string // the working directory, resolved
}

// errFolderAmbiguous reports the two entries (or none, -1) the logical and resolved directories select.
type errFolderAmbiguous struct {
	logical, resolved int
	logicalDir        string
}

func (errFolderAmbiguous) Error() string { return "folder_ambiguous" }

// MatchFolder finds the entry for a working directory (24 The user config file): dir resolved (symlinks followed)
// and its ancestors compared with the entries by identity; the nearest wins. logical is the directory as the
// process was given it ($PWD, or the --folder path as typed), "" when unknown; when it names the same directory and
// selects a different entry than the resolved one (a symlink into another entry's tree, or out of one), the result
// is errFolderAmbiguous. Without a usable logical path the real location's entry applies.
func MatchFolder(entries []Entry, dir, logical string) (FolderMatch, error) {
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return FolderMatch{Index: -1}, err
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return FolderMatch{Index: -1}, err
	}
	m := FolderMatch{Index: matchResolved(entries, resolved), WorkDir: resolved}
	if logical == "" || !filepath.IsAbs(logical) {
		return m, nil
	}
	lfi, err1 := os.Stat(logical)
	rfi, err2 := os.Stat(resolved)
	if err1 != nil || err2 != nil || !os.SameFile(lfi, rfi) {
		return m, nil // $PWD doesn't name the working directory: only the real location counts
	}
	if l := matchLogical(entries, logical); l != m.Index {
		return m, errFolderAmbiguous{logical: l, resolved: m.Index, logicalDir: filepath.Clean(logical)}
	}
	return m, nil
}
