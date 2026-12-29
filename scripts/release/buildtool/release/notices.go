package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Dependency is third-party code built into a release, with its licence and notice files.
type Dependency struct {
	Name  string // "github.com/x/y v1.2.3 (Go)"
	Files []NoticeFile
}

// NoticeFile is one licence or notice file of a dependency.
type NoticeFile struct {
	Name string // relative to the module or package
	Text string
}

// Licence and notice files by the names projects give them: LICENSE, LICENCE.txt, LICENSE-MIT, COPYING, NOTICE.md,
// PATENTS. Source files (license.go) are not.
var (
	reLicenceFile = regexp.MustCompile(`(?i)^(licen[cs]e|copying)([.-][a-z0-9.-]+)?$`)
	reNoticeFile  = regexp.MustCompile(`(?i)^(notice|patents)([.-][a-z0-9.-]+)?$`)
	reSourceFile  = regexp.MustCompile(`(?i)\.(go|js|cjs|mjs|ts|json|html|tmpl|sh|py)$`)
)

// GoNotices reads the Go packages built into the binaries, one per line as module path, version, module directory and
// package directory (tab-separated), and collects each module's licence and notice files: those of the module's root
// and of every directory from there down to a package that is built in, since a package can have a licence of its
// own. The Go standard library comes first, from goroot.
func GoNotices(packages []byte, goroot string) ([]Dependency, error) {
	std := &noticeSet{root: goroot}
	if err := std.add(goroot); err != nil {
		return nil, err
	}
	sets := map[string]*noticeSet{"The Go standard library and runtime": std}
	for line := range strings.Lines(string(packages)) {
		line = strings.TrimSuffix(line, "\n")
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 4 || slices.Contains(f, "") {
			return nil, fmt.Errorf("notices: bad package line %q", line)
		}
		mod, dir := filepath.Clean(f[2]), filepath.Clean(f[3])
		name := f[0] + " " + f[1] + " (Go)"
		s := sets[name]
		if s == nil {
			s = &noticeSet{root: mod}
			sets[name] = s
		}
		if rel, err := filepath.Rel(mod, dir); err != nil || !filepath.IsLocal(rel) {
			return nil, fmt.Errorf("notices: package directory %s is not in its module %s", dir, mod)
		}
		for {
			if err := s.add(dir); err != nil {
				return nil, err
			}
			if dir == mod {
				break
			}
			dir = filepath.Dir(dir)
		}
	}
	if len(sets) == 1 {
		return nil, errors.New("notices: no Go packages")
	}
	return finish(sets)
}

// NPMNotices collects the licence and notice files of every registry package in a `pnpm list --prod --depth Infinity
// --json` listing (workspace packages, link: versions, are kelso's own), and of the packages in dirs.
func NPMNotices(listing []byte, dirs []string) ([]Dependency, error) {
	type node struct {
		Version      string           `json:"version"`
		Path         string           `json:"path"`
		Dependencies map[string]*node `json:"dependencies"`
	}
	var roots []*node
	if err := json.Unmarshal(listing, &roots); err != nil {
		return nil, fmt.Errorf("notices: npm listing: %w", err)
	}
	dirs = slices.Clone(dirs)
	var walk func(n *node, depth int) error
	walk = func(n *node, depth int) error {
		if n == nil {
			return nil
		}
		if depth > 256 {
			return errors.New("notices: npm listing is nested too deep")
		}
		if depth > 0 && !strings.HasPrefix(n.Version, "link:") {
			if n.Path == "" {
				return errors.New("notices: npm listing: a package without a path")
			}
			dirs = append(dirs, n.Path)
		}
		for _, d := range n.Dependencies {
			if err := walk(d, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	for _, r := range roots {
		if err := walk(r, 0); err != nil {
			return nil, err
		}
	}
	sets := map[string]*noticeSet{}
	for _, d := range dirs {
		data, err := os.ReadFile(filepath.Join(d, "package.json")) //nolint:gosec // G304: an installed package
		if err != nil {
			return nil, fmt.Errorf("notices: %w", err)
		}
		var p struct{ Name, Version string }
		if err := json.Unmarshal(data, &p); err != nil || p.Name == "" || p.Version == "" {
			return nil, fmt.Errorf("notices: %s/package.json names no package and version", d)
		}
		name := p.Name + " " + p.Version + " (npm)"
		if sets[name] != nil {
			continue
		}
		sets[name] = &noticeSet{root: d}
		if err := sets[name].add(d); err != nil {
			return nil, err
		}
	}
	return finish(sets)
}

// noticeSet collects one dependency's files.
type noticeSet struct {
	root     string
	files    map[string]string // by name relative to root
	seen     map[string]bool   // directories read
	licensed bool
}

func (s *noticeSet) add(dir string) error {
	if s.seen[dir] {
		return nil
	}
	if s.seen == nil {
		s.seen, s.files = map[string]bool{}, map[string]string{}
	}
	s.seen[dir] = true
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("notices: %w", err)
	}
	for _, e := range entries {
		licence := reLicenceFile.MatchString(e.Name())
		if !e.Type().IsRegular() || reSourceFile.MatchString(e.Name()) || !licence && !reNoticeFile.MatchString(e.Name()) {
			continue
		}
		p := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(p) //nolint:gosec // G304: a dependency's licence file
		if err != nil {
			return fmt.Errorf("notices: %w", err)
		}
		text := cleanNotice(data)
		if text == "" {
			continue
		}
		rel, err := filepath.Rel(s.root, p)
		if err != nil {
			return err
		}
		s.files[filepath.ToSlash(rel)] = text
		s.licensed = s.licensed || licence
	}
	return nil
}

// finish lists the sets by name. A dependency without a licence file is an error: it may not be shipped as it is.
func finish(sets map[string]*noticeSet) ([]Dependency, error) {
	var out []Dependency
	var missing []string
	for name, s := range sets {
		if !s.licensed {
			missing = append(missing, name)
			continue
		}
		d := Dependency{Name: name}
		for f, text := range s.files {
			d.Files = append(d.Files, NoticeFile{Name: f, Text: text})
		}
		slices.SortFunc(d.Files, func(a, b NoticeFile) int { return strings.Compare(a.Name, b.Name) })
		out = append(out, d)
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return nil, fmt.Errorf("notices: no licence file in %s", strings.Join(missing, ", "))
	}
	slices.SortFunc(out, func(a, b Dependency) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// cleanNotice is a file's text with LF line ends, no trailing spaces and no blank lines around it.
func cleanNotice(data []byte) string {
	lines := strings.Split(string(bytes.TrimPrefix(data, []byte("\ufeff"))), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t\r")
	}
	return strings.Trim(strings.Join(lines, "\n"), "\n")
}

// FormatNotices writes the notices file: the notices of the code copied into the repository, then each distinct
// licence or notice text once, under the dependencies that carry it. The bytes depend only on the arguments' content.
func FormatNotices(copied []byte, deps []Dependency) []byte {
	const rule = "================================================================================\n"
	var b bytes.Buffer
	b.WriteString(cleanNotice(copied) + "\n\n" + rule + "Dependencies built into the kelso binaries\n" + rule + "\n")
	carriers := map[string][]string{}
	var texts []string
	for _, d := range deps {
		for _, f := range d.Files {
			if carriers[f.Text] == nil {
				texts = append(texts, f.Text)
			}
			carriers[f.Text] = append(carriers[f.Text], d.Name+": "+f.Name)
		}
	}
	for _, text := range texts {
		b.WriteString(rule + strings.Join(carriers[text], "\n") + "\n" + rule + "\n" + text + "\n\n")
	}
	return append(bytes.TrimRight(b.Bytes(), "\n"), '\n')
}
