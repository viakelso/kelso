// Package filegate reads the files of `key@=path`, `key:@=path` and `--input @path` under the file-read rule of 24
// (Generated service commands):
//
//  1. never a file inside the kelso config or state directory, any profile directory (including the one
//     KELSO_CONFIG_DIR names), or a file that holds a kelso key (also by another name: a hard link);
//  2. without a terminal on stdin, only files under the allowed roots: the resolved working directory's subtree
//     (unless it is the home directory or an ancestor of it), the system temporary directory, and the folder
//     entry's read_roots.
//
// The file is opened first; the checks run on the open file: its identity (device and inode, fstat) and the path
// the kernel reports for the open descriptor, whose ancestors are compared by identity with the refused and allowed
// directories. A symlink swapped in between a check and the read can't slip through, since nothing is checked
// before the open. A refusal is file_refused (exit 2); a missing or unreadable file is a usage error, never text.
//
// The rule protects kelso's own secrets and keeps agents inside the roots; it is not a sandbox (24 What is and isn't
// a boundary): an agent on the same OS user can read the file by other means.
package filegate

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/argv"
	kelso "viakelso.com/kelso/sdk/go"
)

// MaxFile bounds a file read through the gate (the CLI's input limit).
const MaxFile = 4 << 20

// Reasons, the detail of file_refused.
const (
	ReasonSecret       = "kelso_secret"  // inside a kelso config, state or profile directory, or a kelso key file
	ReasonOutsideRoots = "outside_roots" // without a terminal, outside the allowed roots
	ReasonUnverified   = "unverified"    // kelso couldn't tell where the opened file is
	ReasonNotRegular   = "not_regular"   // a directory, device, socket or pipe
)

// Gate is the rule for one command.
type Gate struct {
	// Refused are the kelso config and state directories and every profile directory: nothing at or below them is
	// read.
	Refused []string
	// KeyFiles are files that hold a kelso key outside the refused directories (refused by identity).
	KeyFiles []string
	// Interactive is true when stdin is a terminal: then the allowed roots don't apply.
	Interactive bool
	// WorkDir is the working directory (resolved). It is an allowed root unless it is Home or an ancestor of it.
	WorkDir string
	// Home is the user's home directory.
	Home string
	// TempDir is the system temporary directory.
	TempDir string
	// ReadRoots are the folder entry's read_roots, resolved.
	ReadRoots []string
	// Base is the directory a relative path is opened from (the process's working directory); "" opens it as
	// the process does.
	Base string
}

// Refused returns the file_refused problem (exit 2).
func Refused(reason, msg string) *kelso.Problem {
	return &kelso.Problem{Code: string(problem.FileRefused), Status: http.StatusForbidden, Title: msg, Detail: reason}
}

// ReadFile opens path, checks the open file against the rule and returns its content.
func (g Gate) ReadFile(path string) ([]byte, error) {
	f, err := g.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if err != nil {
		return nil, &argv.UsageError{Msg: "the file of a @= field or --input @ can't be read"}
	}
	if len(b) > MaxFile {
		return nil, &argv.UsageError{Msg: fmt.Sprintf("the file of a @= field or --input @ is larger than %d bytes", MaxFile)}
	}
	return b, nil
}

// Open opens path and checks the open file against the rule; the caller reads it (a staged upload streams it, with
// no MaxFile limit: the stage has its own cap) and closes it.
func (g Gate) Open(path string) (*os.File, error) {
	if g.Base != "" && !filepath.IsAbs(path) {
		path = filepath.Join(g.Base, path)
	}
	// Non-blocking, so a FIFO or a device opens at once and is refused as not regular instead of hanging the command.
	f, err := os.OpenFile(path, openFlags, 0) //nolint:gosec // G304: the rule below checks the opened file
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, &argv.UsageError{Msg: "the file of a @= field or --input @ doesn't exist"}
		}
		return nil, &argv.UsageError{Msg: "the file of a @= field or --input @ can't be opened"}
	}
	if err := g.check(f, path); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// check applies the rule to an open file.
func (g Gate) check(f *os.File, path string) error {
	st, err := f.Stat()
	if err != nil {
		return Refused(ReasonUnverified, "kelso can't tell what the file is")
	}
	if !st.Mode().IsRegular() {
		if st.IsDir() {
			return &argv.UsageError{Msg: "the file of a @= field or --input @ is a directory"}
		}
		return Refused(ReasonNotRegular, "kelso reads only regular files for @= fields and --input @")
	}
	id, ok := idOf(st)
	if !ok {
		return Refused(ReasonUnverified, "kelso can't verify files on this platform")
	}
	// /proc and /sys files look regular but are views of processes and the kernel: another process's environment
	// (a gateway's KELSO_* variables) or this one's open files under other names.
	if pseudo, err := pseudoFile(f); err != nil || pseudo {
		return Refused(ReasonNotRegular, "kelso doesn't read /proc or /sys files for @= fields and --input @")
	}
	// The file itself: a key file, or a file of a refused directory under another name (a hard link).
	for _, k := range g.KeyFiles {
		if kid, ok := statID(k); ok && kid == id {
			return Refused(ReasonSecret, "the file holds a kelso key")
		}
	}
	for _, d := range g.Refused {
		if secretFile(d, id) {
			return Refused(ReasonSecret, "the file is a kelso config, token or key file")
		}
	}
	opened, err := openedPath(f, path)
	if err != nil || !filepath.IsAbs(opened) {
		return Refused(ReasonUnverified, "kelso can't tell where the file is")
	}
	// The path must still name the opened file, so its ancestors are the file's.
	if rid, ok := statID(opened); !ok || rid != id {
		return Refused(ReasonUnverified, "the file moved while kelso read it")
	}
	ancestors := ancestorIDs(filepath.Dir(opened))
	if ancestors == nil {
		return Refused(ReasonUnverified, "kelso can't tell where the file is")
	}
	for _, d := range g.Refused {
		if did, ok := statID(d); ok && slices.Contains(ancestors, did) {
			return Refused(ReasonSecret, "the file is inside a kelso config, state or profile directory")
		}
	}
	if g.Interactive {
		return nil
	}
	for _, r := range g.allowedRoots() {
		if rid, ok := statID(r); ok && slices.Contains(ancestors, rid) {
			return nil
		}
	}
	return Refused(ReasonOutsideRoots, "without a terminal, kelso reads files only under the working directory, the temporary directory and the folder's read_roots")
}

// allowedRoots are the roots that apply without a terminal.
func (g Gate) allowedRoots() []string {
	var roots []string
	if g.WorkDir != "" && !g.workDirCoversHome() {
		roots = append(roots, g.WorkDir)
	}
	if g.TempDir != "" {
		roots = append(roots, g.TempDir)
	}
	return append(roots, g.ReadRoots...)
}

// workDirCoversHome reports whether the working directory is the home directory or an ancestor of it (then it is
// not an allowed root: an agent started in $HOME gets the temporary directory and read_roots only).
func (g Gate) workDirCoversHome() bool {
	if g.Home == "" {
		return false
	}
	wd, home := resolved(g.WorkDir), resolved(g.Home)
	if wd == home {
		return true
	}
	rel, err := filepath.Rel(wd, home)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// resolved resolves symlinks when it can; the path as given otherwise.
func resolved(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// ancestorIDs returns the identities of dir and each of its ancestors up to the root; nil when one can't be read.
func ancestorIDs(dir string) []fileID {
	var out []fileID
	for {
		id, ok := statID(dir)
		if !ok {
			return nil
		}
		out = append(out, id)
		up := filepath.Dir(dir)
		if up == dir {
			return out
		}
		dir = up
	}
}

// secretFile reports whether a file with identity id is one of the files in dir down to three levels
// (config/profiles/<name>/tokens.json): a hard link to a token or key file elsewhere.
func secretFile(dir string, id fileID) bool {
	return walkIDs(dir, 3, id)
}

func walkIDs(dir string, depth int, id fileID) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	if len(entries) > 512 {
		entries = entries[:512]
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		switch {
		case e.Type().IsRegular():
			if fid, ok := lstatID(p); ok && fid == id {
				return true
			}
		case e.IsDir() && depth > 1:
			if walkIDs(p, depth-1, id) {
				return true
			}
		}
	}
	return false
}

func statID(p string) (fileID, bool) {
	st, err := os.Stat(p)
	if err != nil {
		return fileID{}, false
	}
	return idOf(st)
}

func lstatID(p string) (fileID, bool) {
	st, err := os.Lstat(p)
	if err != nil {
		return fileID{}, false
	}
	return idOf(st)
}
