// Package skill is the agent skill shipped with the CLI (24 An agent skill file): one static
// skill in the Agent Skills format (SKILL.md: a name and a description hosts load up front, a body loaded when a
// task touches a service). It teaches the grammar, the first steps, accounts, profiles, exit codes, approvals and
// markers, and lists no ops: current facts come from the CLI at run time.
package skill

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Name is the skill's name and the directory it is installed in.
const Name = "kelso"

//go:embed SKILL.md
var text string

// Text returns SKILL.md as shipped.
func Text() string { return text }

// Versioned returns SKILL.md with the CLI version in its metadata, as installed.
func Versioned(version string) string {
	head, body, ok := strings.Cut(strings.TrimPrefix(text, "---\n"), "\n---\n")
	if !ok {
		return text
	}
	return "---\n" + head + "\nmetadata:\n  kelso-version: \"" + version + "\"\n---\n" + body
}

// Body returns the part after the front matter.
func Body() string {
	_, body, _ := strings.Cut(strings.TrimPrefix(text, "---\n"), "\n---\n")
	return body
}

// EstimateTokens estimates the tokens of a text (about four characters each).
func EstimateTokens(s string) int { return (len(s) + 3) / 4 }

// ErrInWorkTree is the refusal to write inside a git work tree without an explicit --dir.
var ErrInWorkTree = errors.New("skill: the directory is inside a git work tree")

// InWorkTree reports whether dir (or the nearest existing ancestor) is inside a git work tree, as written or with
// symlinks resolved (a skills directory linked into a repository is inside it).
func InWorkTree(dir string) bool {
	d, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	for {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return true
		}
		if r, err := filepath.EvalSymlinks(d); err == nil && r != d && InWorkTree(r) {
			return true
		}
		up := filepath.Dir(d)
		if up == d {
			return false
		}
		d = up
	}
}

// Files are what an install writes, by path relative to the skill directory.
type Files map[string]string

// Install writes the files under dir/kelso/ (0755 directories, 0644 files) and returns the skill directory. A file
// already there is replaced; nothing else in the directory is touched.
func Install(dir string, files Files) (string, error) {
	if dir == "" || !filepath.IsAbs(dir) {
		return "", fmt.Errorf("skill: the skills directory must be an absolute path")
	}
	root := filepath.Join(dir, Name)
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // skills are read by the agent host
			return "", err
		}
		tmp, err := os.CreateTemp(filepath.Dir(p), ".skill-*")
		if err != nil {
			return "", err
		}
		_, werr := tmp.WriteString(content)
		cerr := tmp.Close()
		if werr != nil || cerr != nil {
			_ = os.Remove(tmp.Name())
			return "", errors.Join(werr, cerr)
		}
		if err := os.Chmod(tmp.Name(), 0o644); err != nil { //nolint:gosec // skills are read by the agent host
			_ = os.Remove(tmp.Name())
			return "", err
		}
		if err := os.Rename(tmp.Name(), p); err != nil {
			_ = os.Remove(tmp.Name())
			return "", err
		}
	}
	return root, nil
}
