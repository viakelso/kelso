// Package profile is the CLI's user config and profile resolution (docs/design/24-agent-interface.md, Profiles;
// ADR-0034): config.toml, loaded strictly and written atomically after the whole file is checked; folder entries
// matched by file identity; the resolution order of 24 Choosing the profile (Resolver, the resolve.Resolver of
// cli/internal/resolve); account aliases and defaults turned into the view.
//
// Nothing here is read from a repository: the only inputs are the user config directory, the process's
// environment, its working directory and the flags.
package profile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"viakelso.com/kelso/api/schemas"
	"viakelso.com/kelso/cli/internal/config"
)

// FileName is the user config file in the user config directory.
const FileName = "config.toml"

// maxFile bounds config.toml.
const maxFile = 1 << 20

// File is config.toml (api/schemas/cli-config.v1.json).
type File struct {
	DefaultProfile string              `toml:"default_profile,omitempty"`
	SkillsDir      string              `toml:"skills_dir,omitempty"`
	Profile        map[string]*Profile `toml:"profile,omitempty"`
	Folder         []*Folder           `toml:"folder,omitempty"`
}

// Profile is one [profile.<name>] table.
type Profile struct {
	Kind        string   `toml:"kind,omitempty"`
	Gateway     string   `toml:"gateway,omitempty"`
	Workspace   string   `toml:"workspace,omitempty"`
	Parent      string   `toml:"parent,omitempty"`
	Connections []string `toml:"connections,omitempty"`
	Ops         []string `toml:"ops,omitempty"`
	TTL         string   `toml:"ttl,omitempty"`
	// Accounts maps a connector id to its aliases (alias → connection id) and its default ("default" → reference).
	Accounts map[string]map[string]string `toml:"accounts,omitempty"`
	Note     string                       `toml:"note,omitempty"`
	Focus    *Focus                       `toml:"focus,omitempty"`
	Pin      []string                     `toml:"pin,omitempty"`
	Budget   int                          `toml:"budget,omitempty"`
}

// IsChild reports whether the profile is a child profile.
func (p *Profile) IsChild() bool { return p.Kind == "child" }

// Aliases returns the profile's aliases per service, without the "default" keys.
func (p *Profile) Aliases() map[string]map[string]string {
	out := map[string]map[string]string{}
	for svc, m := range p.Accounts {
		for k, v := range m {
			if k == "default" {
				continue
			}
			if out[svc] == nil {
				out[svc] = map[string]string{}
			}
			out[svc][k] = v
		}
	}
	return out
}

// Folder is one [[folder]] entry.
type Folder struct {
	Path      string            `toml:"path"`
	Profiles  []string          `toml:"profiles"`
	Default   string            `toml:"default,omitempty"`
	Note      string            `toml:"note,omitempty"`
	Focus     *Focus            `toml:"focus,omitempty"`
	Accounts  map[string]string `toml:"accounts,omitempty"`
	Pin       []string          `toml:"pin,omitempty"`
	Budget    int               `toml:"budget,omitempty"`
	ReadRoots []string          `toml:"read_roots,omitempty"`
	// Removed are the child profiles that were removed while the entry allowed them (RemoveProfile). While there are any,
	// the folder chooses no profile: what is left may be more than the child was allowed.
	Removed []string `toml:"removed,omitempty"`
	// PerProfile is what each profile sees in this folder ([folder.profile.<name>], 34 Config changes).
	PerProfile map[string]*FolderProfile `toml:"profile,omitempty"`
}

// FolderProfile is one [folder.profile.<name>] table: the profile's focus and default accounts in the folder.
type FolderProfile struct {
	Focus    *Focus            `toml:"focus,omitempty"`
	Accounts map[string]string `toml:"accounts,omitempty"`
}

// FocusFor is the focus that applies to profile name in the folder: its own table's, else the entry's.
func (f *Folder) FocusFor(name string) *Focus {
	if fp := f.PerProfile[name]; fp != nil && fp.Focus != nil {
		return fp.Focus
	}
	return f.Focus
}

// AccountsFor is the default account per service that applies to profile name in the folder: the entry's, each
// service overridden by the profile's own table.
func (f *Folder) AccountsFor(name string) map[string]string {
	fp := f.PerProfile[name]
	if len(f.Accounts) == 0 && (fp == nil || len(fp.Accounts) == 0) {
		return nil
	}
	out := map[string]string{}
	for k, v := range f.Accounts {
		out[k] = v
	}
	if fp != nil {
		for k, v := range fp.Accounts {
			out[k] = v
		}
	}
	return out
}

// Focus is a soft limit.
type Focus struct {
	Services []string `toml:"services,omitempty"`
	Accounts []string `toml:"accounts,omitempty"`
	Ops      []string `toml:"ops,omitempty"`
}

// Names returns the profile names in order.
func (f *File) Names() []string {
	out := make([]string, 0, len(f.Profile))
	for n := range f.Profile {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ConfigError is a config.toml that kelso refuses, with the line it found the problem on (0 when it has none).
type ConfigError struct {
	Path string // the file
	Line int
	Msg  string
}

func (e *ConfigError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("%s:%d: %s", e.Path, e.Line, e.Msg)
	}
	return e.Path + ": " + e.Msg
}

var (
	schemaOnce sync.Once
	schema     *jsonschema.Schema
	schemaErr  error
)

func configSchema() (*jsonschema.Schema, error) {
	schemaOnce.Do(func() {
		d, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.CLIConfigV1))
		if err != nil {
			schemaErr = err
			return
		}
		c := jsonschema.NewCompiler()
		if err := c.AddResource("cli-config.v1.json", d); err != nil {
			schemaErr = err
			return
		}
		schema, schemaErr = c.Compile("cli-config.v1.json")
	})
	return schema, schemaErr
}

// Parse decodes config.toml strictly: a TOML error (a duplicate key among them), a document the schema refuses (an
// unknown key, a wrong type, an alias named default, a note over 500 characters or on two lines) or a key the
// struct doesn't know is a ConfigError naming the line. It doesn't check what needs the file system (Check does).
func Parse(path string, src []byte) (*File, error) {
	var doc map[string]any
	if _, err := toml.NewDecoder(bytes.NewReader(src)).Decode(&doc); err != nil {
		var pe toml.ParseError
		if errors.As(err, &pe) {
			return nil, &ConfigError{Path: path, Line: pe.Position.Line, Msg: pe.Message}
		}
		return nil, &ConfigError{Path: path, Msg: err.Error()}
	}
	s, err := configSchema()
	if err != nil {
		return nil, err
	}
	j, err := json.Marshal(doc)
	if err != nil {
		return nil, &ConfigError{Path: path, Msg: err.Error()}
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(j))
	if err != nil {
		return nil, &ConfigError{Path: path, Msg: err.Error()}
	}
	if err := s.Validate(inst); err != nil {
		return nil, schemaError(path, src, err)
	}
	var f File
	md, err := toml.NewDecoder(bytes.NewReader(src)).Decode(&f)
	if err != nil {
		return nil, &ConfigError{Path: path, Msg: err.Error()}
	}
	if u := md.Undecoded(); len(u) > 0 {
		return nil, &ConfigError{Path: path, Line: lineOf(src, u[0]), Msg: "unknown key " + u[0].String()}
	}
	if f.Profile == nil {
		f.Profile = map[string]*Profile{}
	}
	for name, p := range f.Profile {
		if p == nil {
			f.Profile[name] = &Profile{}
		}
	}
	for _, fe := range f.Folder {
		for name, fp := range fe.PerProfile {
			if fp == nil {
				fe.PerProfile[name] = &FolderProfile{}
			}
		}
	}
	return &f, nil
}

// schemaError turns a schema violation into a ConfigError at the deepest location the validator names.
func schemaError(path string, src []byte, err error) error {
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return &ConfigError{Path: path, Msg: err.Error()}
	}
	leaf := ve
	for len(leaf.Causes) > 0 {
		leaf = leaf.Causes[0]
	}
	loc := leaf.InstanceLocation
	msg := leaf.Error()
	// The validator's message starts with the location and the schema; keep what follows.
	if i := strings.LastIndex(msg, ": "); i >= 0 && i+2 < len(msg) {
		msg = msg[i+2:]
	}
	// An unknown key: the line is the key's own.
	if strings.HasPrefix(msg, "additional properties '") {
		if k, _, ok := strings.Cut(strings.TrimPrefix(msg, "additional properties '"), "'"); ok {
			loc = append(append([]string(nil), loc...), k)
		}
	}
	where := strings.Join(leaf.InstanceLocation, ".")
	if where == "" {
		where = "the document"
	}
	return &ConfigError{Path: path, Line: lineOf(src, loc), Msg: where + ": " + msg}
}

// Check runs the rules the schema can't state, against the file system: every profile a folder or default_profile
// names exists; a folder's default is one of its profiles; a child's parent is a login profile; two folder entries
// with the same directory (by file identity) are an error. It returns the folder entries with their directories
// resolved.
func Check(path string, src []byte, f *File, home string) ([]Entry, error) {
	cfgErr := func(loc []string, format string, a ...any) error {
		return &ConfigError{Path: path, Line: lineOf(src, loc), Msg: fmt.Sprintf(format, a...)}
	}
	if f.DefaultProfile != "" && f.Profile[f.DefaultProfile] == nil {
		return nil, cfgErr([]string{"default_profile"}, "default_profile %q names no profile", f.DefaultProfile)
	}
	for _, name := range f.Names() {
		p := f.Profile[name]
		if !p.IsChild() {
			continue
		}
		parent := f.Profile[p.Parent]
		switch {
		case parent == nil:
			return nil, cfgErr([]string{"profile", name, "parent"}, "profile %s: parent %q names no profile", name, p.Parent)
		case parent.IsChild():
			return nil, cfgErr([]string{"profile", name, "parent"}, "profile %s: parent %s is a child profile; a parent must be a login profile", name, p.Parent)
		}
	}
	entries := make([]Entry, 0, len(f.Folder))
	for i, fe := range f.Folder {
		at := []string{"folder", fmt.Sprint(i)}
		for _, p := range fe.Profiles {
			if f.Profile[p] == nil {
				return nil, cfgErr(append(at, "profiles"), "folder %s: profile %q names no profile", fe.Path, p)
			}
		}
		if fe.Default != "" && !slices.Contains(fe.Profiles, fe.Default) {
			return nil, cfgErr(append(at, "default"), "folder %s: default %q is not one of its profiles", fe.Path, fe.Default)
		}
		for _, name := range sortedKeys(fe.PerProfile) {
			if !slices.Contains(fe.Profiles, name) {
				return nil, cfgErr(append(at, "profile", name), "folder %s: profile.%q is not one of its profiles", fe.Path, name)
			}
		}
		e, err := newEntry(fe, home)
		if err != nil {
			return nil, cfgErr(append(at, "path"), "folder %s: %v", fe.Path, err)
		}
		for j, r := range fe.ReadRoots {
			if _, err := expandHome(r, home); err != nil {
				return nil, cfgErr(append(at, "read_roots", fmt.Sprint(j)), "folder %s: read_roots: %v", fe.Path, err)
			}
		}
		for _, prev := range entries {
			if e.info != nil && prev.info != nil && os.SameFile(e.info, prev.info) {
				return nil, cfgErr(at, "folder %s is the same directory as folder %s", fe.Path, prev.Folder.Path)
			}
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// Config is a loaded, checked config.toml.
type Config struct {
	Path    string // the file
	Src     []byte // its bytes as read ("" when the file doesn't exist)
	File    *File
	Entries []Entry // the folder entries, in file order, directories resolved
	Exists  bool
}

// Load reads and checks config.toml at path; a missing file is an empty config. The file must be a regular file
// only the user can access (as every state file of the CLI).
func Load(path, home string) (*Config, error) {
	src, err := config.ReadPrivateFile(path, maxFile)
	if errors.Is(err, fs.ErrNotExist) {
		return &Config{Path: path, File: &File{Profile: map[string]*Profile{}}}, nil
	}
	if err != nil {
		return nil, err
	}
	return FromBytes(path, src, home)
}

// FromBytes parses and checks config.toml's content.
func FromBytes(path string, src []byte, home string) (*Config, error) {
	f, err := Parse(path, src)
	if err != nil {
		return nil, err
	}
	entries, err := Check(path, src, f, home)
	if err != nil {
		return nil, err
	}
	return &Config{Path: path, Src: src, File: f, Entries: entries, Exists: true}, nil
}

// Write checks the new content as Load would and replaces the file atomically (0600, in a 0700 directory). A file
// kelso would refuse to load is never written.
func Write(path string, src []byte, home string) (*Config, error) {
	c, err := FromBytes(path, src, home)
	if err != nil {
		return nil, err
	}
	if err := config.WriteFileAtomic(path, src); err != nil {
		return nil, err
	}
	return c, nil
}

// LockFile is the advisory lock beside config.toml that every change to the file holds from reading it to
// replacing it, so two kelso commands never write over each other's change.
const LockFile = "config.toml.lock"

// Update changes config.toml under its lock: it loads the file as it is now, passes it to edit, and writes what
// edit returns after the checks of Write; edit returning nil bytes writes nothing. It returns the config written
// (or the one loaded when nothing was written).
func Update(ctx context.Context, path, home string, edit func(*Config) ([]byte, error)) (*Config, error) {
	unlock, err := config.Lock(ctx, filepath.Join(filepath.Dir(path), LockFile))
	if err != nil {
		return nil, err
	}
	defer unlock()
	cur, err := Load(path, home)
	if err != nil {
		return nil, err
	}
	src, err := edit(cur)
	if err != nil || src == nil {
		return cur, err
	}
	return Write(path, src, home)
}
