package profile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/resolve"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/view"
)

// DefaultName is the profile a legacy login moves into.
const DefaultName = "default"

// Resolver implements resolve.Resolver over the user config directory (24 Choosing the profile).
type Resolver struct {
	// Environ lists the environment (os.Environ), to find KELSO_ACCOUNT_<SERVICE> variables; nil: none are read.
	Environ func() []string
	// Connections returns the connections the resolved profile can see (the catalog cache, or a listing), used
	// only when an account reference in the config or the environment needs them: every reference is checked
	// against aliases, labels and ids together, so none ranks over another. nil: references resolve locally
	// (aliases and connection ids only).
	Connections func(ctx context.Context, r resolve.Resolved) (resolve.ConnectionSource, error)
	// Notice receives the one-line notices of resolution (a legacy login moved, a folder default overridden).
	Notice func(string)
	// NoView skips the view (and every account reference): for commands that only need the profile's directory.
	NoView bool
}

var _ resolve.Resolver = (*Resolver)(nil)

func (r *Resolver) notice(format string, a ...any) {
	if r.Notice != nil {
		r.Notice(fmt.Sprintf(format, a...))
	}
}

// getenvOf turns a lookup into a getenv.
func getenvOf(env func(string) (string, bool)) func(string) string {
	return func(k string) string {
		if env == nil {
			return ""
		}
		v, _ := env(k)
		return v
	}
}

// Home is the user's home directory as the environment states it.
func Home(getenv func(string) string) string {
	if runtime.GOOS == "windows" {
		if h := getenv("USERPROFILE"); h != "" {
			return h
		}
	}
	return getenv("HOME")
}

// Paths are where the user config lives.
type Paths struct {
	UserDir string // the user config directory
	Config  string // config.toml
	Home    string
}

// PathsFor returns the user config paths for an environment.
func PathsFor(getenv func(string) string) (Paths, error) {
	dir, err := config.UserDir(getenv)
	if err != nil {
		return Paths{}, err
	}
	return Paths{UserDir: dir, Config: filepath.Join(dir, FileName), Home: Home(getenv)}, nil
}

// Prepare moves a legacy login at the user config directory's root into profiles/default/ and adds the profile to
// config.toml (once; idempotent). It returns the config, loaded.
func Prepare(ctx context.Context, p Paths, getenv func(string) string, notice func(string)) (*Config, error) {
	if config.HasLegacyState(p.UserDir) {
		moved, err := config.Migrate(ctx, p.UserDir, DefaultName, getenv)
		if err != nil {
			return nil, err
		}
		if _, err := Update(ctx, p.Config, p.Home, func(cfg *Config) ([]byte, error) {
			if cfg.File.Profile[DefaultName] != nil {
				return nil, nil
			}
			gw := ""
			if c, err := (config.Store{Dir: config.ProfileDir(p.UserDir, DefaultName)}).Load(); err == nil {
				gw = c.Gateway
			}
			return AddProfile(cfg.Src, DefaultName, &Profile{Gateway: gw})
		}); err != nil {
			return nil, err
		}
		if len(moved) > 0 && notice != nil {
			notice(fmt.Sprintf("kelso: moved your sign-in into the profile %q (%s); settings now live in %s",
				DefaultName, config.ProfileDir(p.UserDir, DefaultName), p.Config))
		}
	}
	return Load(p.Config, p.Home)
}

func rerr(code problem.Code, msg string, choices ...kelso.Choice) *resolve.Error {
	return &resolve.Error{Code: code, Message: msg, Choices: choices}
}

// ErrNoProfile is Resolve's answer where nobody has signed in yet and nothing names a profile. A command that only looks
// whether there is a sign-in goes on with it.
var ErrNoProfile = rerr(problem.Unauthenticated, "no profile yet: run `kelso login --gateway https://…`")

func profileChoices(names []string) []kelso.Choice {
	out := make([]kelso.Choice, 0, len(names))
	for _, n := range names {
		out = append(out, kelso.Choice{Ref: n})
	}
	return out
}

// insideProfiles reports whether dir is a direct child of the user config's profiles/ directory (by identity of
// its parent), and its name.
func insideProfiles(dir, userDir string) (string, bool) {
	pfi, err := os.Stat(filepath.Join(userDir, config.ProfilesDir))
	if err != nil {
		return "", false
	}
	parent := filepath.Dir(dir)
	if real, err := filepath.EvalSymlinks(parent); err == nil {
		parent = real
	}
	fi, err := os.Stat(parent)
	if err != nil || !os.SameFile(fi, pfi) {
		return "", false
	}
	return filepath.Base(dir), true
}

// Resolve chooses the profile, the folder entry and the view (24 Choosing the profile, Choosing the account).
func (r *Resolver) Resolve(ctx context.Context, in resolve.Inputs) (resolve.Resolved, error) {
	getenv := getenvOf(in.Env)
	paths, err := PathsFor(getenv)
	cfgDir := getenv("KELSO_CONFIG_DIR")
	explicit, rule := "", resolve.Rule("")
	if cfgDir != "" {
		dir, aerr := filepath.Abs(filepath.Clean(cfgDir))
		if aerr != nil {
			return resolve.Resolved{}, aerr
		}
		name, inside := "", false
		if err == nil {
			name, inside = insideProfiles(dir, paths.UserDir)
		}
		if !inside {
			return r.configDirOnly(ctx, in, dir)
		}
		explicit, rule = name, resolve.RuleConfigDirProfile
		// KELSO_CONFIG_DIR wins, but a flag or KELSO_PROFILE that names another profile is a mistake to report,
		// not to ignore.
		for _, other := range []struct{ name, from string }{{in.Args.Profile, "--profile"}, {getenv("KELSO_PROFILE"), "KELSO_PROFILE"}} {
			if other.name != "" && other.name != name {
				return resolve.Resolved{}, rerr(problem.InvalidInput, fmt.Sprintf(
					"KELSO_CONFIG_DIR is the directory of profile %s, but %s names profile %s; unset one of them", name, other.from, other.name))
			}
		}
	}
	if err != nil {
		return resolve.Resolved{}, err
	}
	cfg, err := Prepare(ctx, paths, getenv, r.Notice)
	if err != nil {
		return resolve.Resolved{}, err
	}
	if explicit == "" {
		switch {
		case in.Args.Profile != "":
			explicit, rule = in.Args.Profile, resolve.RuleFlag
		case getenv("KELSO_PROFILE") != "":
			explicit, rule = getenv("KELSO_PROFILE"), resolve.RuleEnv
		}
	}

	entry, workDir, err := entryFor(cfg, in, getenv)
	if err != nil {
		return resolve.Resolved{}, err
	}

	name, overrides, err := chooseProfile(cfg.File, entry, explicit, rule)
	if err != nil {
		return resolve.Resolved{}, err
	}
	if rule == "" {
		switch {
		case entry != nil && len(entry.Folder.Profiles) == 1:
			rule = resolve.RuleFolderOnly
		case entry != nil:
			rule = resolve.RuleFolderDefault
		case cfg.File.DefaultProfile != "":
			rule = resolve.RuleDefaultProfile
		default:
			rule = resolve.RuleOnlyProfile
		}
	}
	if overrides != "" {
		src := map[resolve.Rule]string{resolve.RuleFlag: "--profile", resolve.RuleEnv: "KELSO_PROFILE",
			resolve.RuleConfigDirProfile: "KELSO_CONFIG_DIR"}[rule]
		r.notice("kelso: profile %s from %s overrides this folder's default %s", name, src, overrides)
	}
	p := cfg.File.Profile[name]
	out := resolve.Resolved{
		Profile:          resolve.Profile{Name: name, Kind: resolve.KindLogin, Gateway: p.Gateway},
		Rule:             rule,
		WorkDir:          workDir,
		OverridesDefault: overrides,
		Client:           resolve.Client{Dir: config.ProfileDir(paths.UserDir, name)},
	}
	if p.IsChild() {
		out.Profile.Kind, out.Profile.Parent = resolve.KindChild, p.Parent
		out.Profile.Gateway = cfg.File.Profile[p.Parent].Gateway
	}
	if entry != nil {
		out.Folder = folderOf(*entry, name, paths.Home)
	}
	out.Accounts = resolve.Accounts{Aliases: p.Aliases()}
	if err := r.buildView(ctx, in, cfg.File, p, entry, &out); err != nil {
		return resolve.Resolved{}, err
	}
	return out, nil
}

// entryFor finds the folder entry of the inputs' working directory (--folder, KELSO_FOLDER, the working directory):
// nil when none applies. It returns the resolved working directory.
func entryFor(cfg *Config, in resolve.Inputs, getenv func(string) string) (*Entry, string, error) {
	work, logical := in.Cwd, getenv("PWD")
	if f := in.Args.Folder; f != "" || getenv("KELSO_FOLDER") != "" {
		if f == "" {
			f = getenv("KELSO_FOLDER")
		}
		if !filepath.IsAbs(f) {
			f = filepath.Join(in.Cwd, f)
		}
		fi, serr := os.Stat(f)
		if serr != nil || !fi.IsDir() {
			return nil, "", rerr(problem.InvalidInput, "--folder "+f+" is not a directory")
		}
		work, logical = f, filepath.Clean(f)
	}
	m, err := MatchFolder(cfg.Entries, work, logical)
	var amb errFolderAmbiguous
	if errors.As(err, &amb) {
		name := func(i int) string {
			if i < 0 {
				return "no folder entry"
			}
			return "folder " + cfg.Entries[i].Folder.Path
		}
		return nil, "", rerr(problem.FolderAmbiguous, fmt.Sprintf(
			"%s selects %s, but its real location %s selects %s; cd to the real directory or pass --folder",
			amb.logicalDir, name(amb.logical), m.WorkDir, name(amb.resolved)))
	}
	if err != nil {
		return nil, "", rerr(problem.InvalidInput, "the working directory: "+err.Error())
	}
	var entry *Entry
	if m.Index >= 0 {
		entry = &cfg.Entries[m.Index]
	}
	return entry, m.WorkDir, nil
}

// FolderEntry returns the folder entry that applies where the inputs say (as Resolve finds it, the symlink check
// included) and the config it is in; nil when none applies. It chooses no profile.
func (r *Resolver) FolderEntry(ctx context.Context, in resolve.Inputs) (*Entry, *Config, error) {
	getenv := getenvOf(in.Env)
	paths, err := PathsFor(getenv)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := Prepare(ctx, paths, getenv, r.Notice)
	if err != nil {
		return nil, nil, err
	}
	entry, _, err := entryFor(cfg, in, getenv)
	return entry, cfg, err
}

// chooseProfile applies rules 2 to 6; explicit is the name rule 1 (inside profiles/), 2 or 3 chose.
func chooseProfile(f *File, entry *Entry, explicit string, rule resolve.Rule) (name, overrides string, err error) {
	if explicit != "" {
		if entry != nil && f.Profile[explicit] == nil && slices.Contains(entry.Folder.Removed, explicit) {
			return "", "", Unconfirmed(entry.Folder)
		}
		if f.Profile[explicit] == nil {
			return "", "", rerr(problem.InvalidInput, "no profile "+explicit+" in config.toml", profileChoices(f.Names())...)
		}
		if entry != nil {
			if !slices.Contains(entry.Folder.Profiles, explicit) {
				if len(entry.Folder.Removed) > 0 {
					return "", "", Unconfirmed(entry.Folder)
				}
				return "", "", rerr(problem.ProfileNotAllowed, fmt.Sprintf("profile %s is not allowed in folder %s (from %s)",
					explicit, entry.Folder.Path, ruleSource(rule)), profileChoices(entry.Folder.Profiles)...)
			}
			if entry.Folder.Default != "" && entry.Folder.Default != explicit {
				overrides = entry.Folder.Default
			}
		}
		return explicit, overrides, nil
	}
	if entry != nil {
		if len(entry.Folder.Removed) > 0 {
			return "", "", Unconfirmed(entry.Folder)
		}
		if n := folderChoice(entry.Folder.Profiles, entry.Folder.Default); n != "" {
			return n, "", nil
		}
		return "", "", rerr(problem.ProfileAmbiguous, fmt.Sprintf("folder %s allows %d profiles and has no default; pass --profile or set KELSO_PROFILE",
			entry.Folder.Path, len(entry.Folder.Profiles)), profileChoices(entry.Folder.Profiles)...)
	}
	if n := folderChoice(f.Names(), f.DefaultProfile); n != "" {
		return n, "", nil
	}
	if len(f.Profile) == 0 {
		return "", "", ErrNoProfile
	}
	return "", "", rerr(problem.ProfileAmbiguous, fmt.Sprintf("%d profiles and no folder entry or default_profile applies; pass --profile or set KELSO_PROFILE",
		len(f.Profile)), profileChoices(f.Names())...)
}

// Served are the allowed profiles but a login profile whose child is also allowed: the child exists to
// limit its parent for agents, so the parent stays the person's, reached with --profile.
func Served(f *File, allowed []string) []string {
	var out []string
	for _, name := range allowed {
		superseded := false
		for _, other := range allowed {
			if p := f.Profile[other]; p != nil && p.IsChild() && p.Parent == name {
				superseded = true
			}
		}
		if !superseded {
			out = append(out, name)
		}
	}
	return out
}

// Unconfirmed is the refusal of a folder entry whose child profile was removed. It names no profile that is left: an
// agent would take it as the way on.
func Unconfirmed(f *Folder) *resolve.Error {
	what := "profile " + strings.Join(f.Removed, "") + " was removed"
	if len(f.Removed) > 1 {
		what = "profiles " + strings.Join(f.Removed, ", ") + " were removed"
	}
	e := rerr(problem.ProfileNotAllowed, fmt.Sprintf(
		"%s, which folder %s used; kelso chooses no other here until a person confirms what agents may use", what, f.Path))
	e.Next = [][]string{append([]string{"kelso", "folder", "confirm", f.Path}, ConfirmArgs(f)...)}
	return e
}

// ConfirmArgs are what `kelso folder confirm <path>` needs besides the path: a profile, where the entry has none left.
func ConfirmArgs(f *Folder) []string {
	if len(f.Profiles) == 0 {
		return []string{"--profile", "<name>"}
	}
	return nil
}

// folderChoice is the profile that applies by itself among names: def, or the only one; "" when nothing chooses.
func folderChoice(names []string, def string) string {
	switch {
	case def != "":
		return def
	case len(names) == 1:
		return names[0]
	}
	return ""
}

// Elsewhere is the profile that applies by itself where no folder entry does, now and once name is removed.
func Elsewhere(f *File, name string) (now, then string) {
	def := f.DefaultProfile
	if def == name {
		def = ""
	}
	return folderChoice(f.Names(), f.DefaultProfile), folderChoice(without(f.Names(), name), def)
}

// widens reports whether the folder would by itself give more once its child name is removed: `kelso mcp` would serve, or
// commands would use, a login they don't now, or the entry has no profile left, so that default_profile would apply.
func widens(f *File, fe *Folder, name string) bool {
	rest, def := without(fe.Profiles, name), fe.Default
	if def == name {
		def = ""
	}
	served := Served(f, fe.Profiles)
	for _, n := range Served(f, rest) {
		if p := f.Profile[n]; (p == nil || !p.IsChild()) && !slices.Contains(served, n) {
			return true
		}
	}
	n := folderChoice(rest, def)
	p := f.Profile[n]
	return len(rest) == 0 || n != "" && (p == nil || !p.IsChild()) && n != folderChoice(fe.Profiles, fe.Default)
}

func ruleSource(rule resolve.Rule) string {
	switch rule {
	case resolve.RuleFlag:
		return "--profile"
	case resolve.RuleEnv:
		return "KELSO_PROFILE"
	case resolve.RuleConfigDirProfile:
		return "KELSO_CONFIG_DIR"
	}
	return string(rule)
}

// folderOf is the folder entry as it applies to profile name.
func folderOf(e Entry, name, home string) *resolve.Folder {
	f := e.Folder
	out := &resolve.Folder{Path: f.Path, Dir: e.Dir, Profiles: slices.Clone(f.Profiles), Default: f.Default, Note: f.Note,
		Pins: slices.Clone(f.Pin), Budget: f.Budget}
	if fc := f.FocusFor(name); fc != nil {
		out.Focus = resolve.Focus{Services: fc.Services, Accounts: fc.Accounts, Ops: fc.Ops}
	}
	out.Accounts = f.AccountsFor(name)
	for _, rr := range f.ReadRoots {
		p, err := expandHome(rr, home)
		if err != nil {
			continue
		}
		if real, err := filepath.EvalSymlinks(p); err == nil {
			out.ReadRoots = append(out.ReadRoots, real)
		}
	}
	return out
}

// configDirOnly is rule 1 outside profiles/: that directory is the only profile and no config is read. The
// environment's account defaults still apply (they are the process's, not a file's).
func (r *Resolver) configDirOnly(ctx context.Context, in resolve.Inputs, dir string) (resolve.Resolved, error) {
	meta, err := (config.Store{Dir: dir}).LoadMeta()
	if err != nil {
		return resolve.Resolved{}, err
	}
	out := resolve.Resolved{Profile: resolve.Profile{Kind: resolve.KindLogin}, Rule: resolve.RuleConfigDir, Client: resolve.Client{Dir: dir}}
	if meta != nil {
		out.Profile.Name = meta.Name
		if meta.Kind == config.KindChild {
			out.Profile.Kind = resolve.KindChild
			out.Profile.Parent = meta.Child.Parent
		}
	}
	if c, err := (config.Store{Dir: dir}).Load(); err == nil {
		out.Profile.Gateway = c.Gateway
	}
	if in.Cwd != "" {
		if wd, err := filepath.EvalSymlinks(in.Cwd); err == nil {
			out.WorkDir = wd
		}
	}
	if err := r.buildView(ctx, in, &File{}, &Profile{}, nil, &out); err != nil {
		return resolve.Resolved{}, err
	}
	return out, nil
}

// EnvName is the KELSO_ACCOUNT_ suffix of a connector id: upper case, with - and . as _.
func EnvName(service string) string {
	return strings.NewReplacer("-", "_", ".", "_").Replace(strings.ToUpper(service))
}

const envPrefix = "KELSO_ACCOUNT_"

// buildView fills out.View: the focus, the account defaults as connection ids (env, folder, profile), pins, budget
// and note (24 The view). It also sets out.Accounts.Source when a reference needed the connections.
func (r *Resolver) buildView(ctx context.Context, in resolve.Inputs, f *File, p *Profile, entry *Entry, out *resolve.Resolved) error {
	v := view.View{Profile: out.Profile.Name}
	if r.NoView {
		out.View = v
		return nil
	}
	var src resolve.ConnectionSource
	source := func() (resolve.ConnectionSource, error) {
		if src != nil || r.Connections == nil {
			return src, nil
		}
		s, err := r.Connections(ctx, *out)
		if err != nil {
			return nil, err
		}
		src = s
		out.Accounts.Source = s
		return s, nil
	}
	ref := func(service, ref string) (string, error) {
		s, err := source()
		if err != nil {
			return "", err
		}
		if s != nil {
			a := out.Accounts
			a.Source = s
			return a.Resolve(ctx, service, ref)
		}
		return localRef(out.Accounts.Aliases, service, ref)
	}

	focus, note, pins, budget := p.Focus, p.Note, p.Pin, p.Budget
	if entry != nil {
		focus, note = entry.Folder.FocusFor(out.Profile.Name), entry.Folder.Note
		if entry.Folder.Pin != nil {
			pins = entry.Folder.Pin
		}
		if entry.Folder.Budget != 0 {
			budget = entry.Folder.Budget
		}
	}
	v.Note, v.Pin, v.Budget = note, slices.Clone(pins), budget
	if focus != nil {
		v.Services, v.Ops = slices.Clone(focus.Services), slices.Clone(focus.Ops)
		if focus.Accounts != nil {
			v.Accounts = []string{}
			for _, a := range focus.Accounts {
				id, err := r.anyServiceRef(ctx, out.Accounts.Aliases, source, a)
				if err != nil {
					return fmt.Errorf("focus account %s: %w", a, err)
				}
				if err := keptRef("focus account", out.Accounts.Aliases, a, id); err != nil {
					return err
				}
				v.Accounts = append(v.Accounts, id)
			}
		}
	}

	// Defaults, nearest first: the environment, the folder entry, the profile.
	type def struct {
		ref  string
		from view.Source
	}
	defaults := map[string]def{}
	for svc, m := range p.Accounts {
		if d := m["default"]; d != "" {
			defaults[svc] = def{d, view.SourceProfile}
		}
	}
	if entry != nil {
		for svc, d := range entry.Folder.AccountsFor(out.Profile.Name) {
			defaults[svc] = def{d, view.SourceFolder}
		}
	}
	envDefs, err := r.envDefaults(f, p, entry, source)
	if err != nil {
		return err
	}
	for svc, d := range envDefs {
		if prev, ok := defaults[svc]; ok && prev.from == view.SourceFolder && prev.ref != d {
			r.notice("kelso: account %s from %s%s overrides this folder's default %s", d, envPrefix, EnvName(svc), prev.ref)
		}
		defaults[svc] = def{d, view.SourceEnv}
	}
	for _, svc := range sortedKeys(defaults) {
		d := defaults[svc]
		id, err := ref(svc, d.ref)
		if err != nil {
			var re *resolve.Error
			if errors.As(err, &re) {
				re.Message = fmt.Sprintf("the %s default account %s: %s", d.from, d.ref, re.Message)
				return re
			}
			return err
		}
		if d.from != view.SourceEnv {
			if err := keptRef(string(d.from)+" default account", out.Accounts.Aliases, svc+"@"+strings.TrimPrefix(d.ref, svc+"@"), id); err != nil {
				return err
			}
		}
		if v.Defaults == nil {
			v.Defaults = map[string]string{}
		}
		v.Defaults[svc] = id
		if d.from != view.SourceProfile {
			if v.DefaultsFrom == nil {
				v.DefaultsFrom = map[string]view.Source{}
			}
			v.DefaultsFrom[svc] = d.from
		}
	}
	if s := in.Args.Services; s != nil {
		v = v.Narrow(view.View{Services: slices.Clone(s)})
		if v.Services == nil {
			v.Services = slices.Clone(s)
		}
	}
	if _, err := v.Canonical(); err != nil {
		return rerr(problem.InvalidInput, "the view of this profile and folder is invalid: "+err.Error())
	}
	out.View = v
	return nil
}

// envDefaults reads KELSO_ACCOUNT_<SERVICE>: the suffix is the connector id upper-cased with - and . as _. A name two
// known connector ids share is an error; a simple name (no _) is its connector id in lower case.
func (r *Resolver) envDefaults(f *File, p *Profile, entry *Entry, source func() (resolve.ConnectionSource, error)) (map[string]string, error) {
	if r.Environ == nil {
		return nil, nil
	}
	set := map[string]string{}
	for _, kv := range r.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if ok && strings.HasPrefix(k, envPrefix) && len(k) > len(envPrefix) && v != "" {
			set[k[len(envPrefix):]] = v
		}
	}
	if len(set) == 0 {
		return nil, nil
	}
	known := map[string]bool{}
	for svc := range p.Accounts {
		known[svc] = true
	}
	if p.Focus != nil {
		for _, s := range p.Focus.Services {
			known[s] = true
		}
	}
	for _, e := range f.Folder {
		settings := []*FolderProfile{{Focus: e.Focus, Accounts: e.Accounts}}
		for _, fp := range e.PerProfile {
			settings = append(settings, fp)
		}
		for _, fp := range settings {
			for svc := range fp.Accounts {
				known[svc] = true
			}
			if fp.Focus != nil {
				for _, s := range fp.Focus.Services {
					known[s] = true
				}
			}
		}
	}
	_ = entry
	needList := false
	for name := range set {
		if strings.Contains(name, "_") {
			needList = true
		}
	}
	if needList {
		s, err := source()
		if err != nil {
			return nil, err
		}
		if s != nil {
			conns, err := s.Connections(context.Background())
			if err != nil {
				return nil, err
			}
			for _, c := range conns {
				known[c.Service] = true
			}
		}
	}
	out := map[string]string{}
	for name, ref := range set {
		var match []string
		for svc := range known {
			if EnvName(svc) == name {
				match = append(match, svc)
			}
		}
		sort.Strings(match)
		switch {
		case len(match) > 1:
			return nil, rerr(problem.InvalidInput, fmt.Sprintf("%s%s names %s; it is ambiguous, use account references on the command line instead",
				envPrefix, name, strings.Join(match, " and ")))
		case len(match) == 1:
			out[match[0]] = ref
		case !strings.Contains(name, "_"):
			out[strings.ToLower(name)] = ref
		}
	}
	return out, nil
}

// anyServiceRef resolves a focus account reference, optionally service-prefixed; without a prefix it may name an
// account of any service, and more than one match is account_ambiguous.
func (r *Resolver) anyServiceRef(ctx context.Context, aliases map[string]map[string]string, source func() (resolve.ConnectionSource, error), ref string) (string, error) {
	s, err := source()
	if err != nil {
		return "", err
	}
	if svc, _, ok := strings.Cut(ref, "@"); ok {
		if s != nil {
			return resolve.Accounts{Aliases: aliases, Source: s}.Resolve(ctx, svc, ref)
		}
		return localRef(aliases, svc, ref)
	}
	matched := map[string]bool{}
	for _, m := range aliases {
		if id, ok := m[ref]; ok {
			matched[id] = true
		}
	}
	if s == nil {
		if strings.HasPrefix(ref, "con_") {
			matched[ref] = true
		}
	} else {
		conns, err := s.Connections(ctx)
		if err != nil {
			return "", err
		}
		for _, c := range conns {
			if c.ID == ref || c.Label == ref {
				matched[c.ID] = true
			}
		}
	}
	switch len(matched) {
	case 1:
		for id := range matched {
			return id, nil
		}
	case 0:
		return "", rerr(problem.AccountUnknown, ref+" names no account of this profile")
	}
	return "", rerr(problem.AccountAmbiguous, ref+" names more than one account; prefix the service (github@"+ref+") or use the connection id")
}

// keptRef refuses a connection's name in config.toml: a name can pass to another connection, and the file would then send
// calls to that one. What a person's own file says for good is an alias, an id, or a kind (me, bot). id is what ref names now.
func keptRef(what string, aliases map[string]map[string]string, ref, id string) error {
	svc, name, prefixed := strings.Cut(ref, "@")
	if !prefixed {
		name = ref
	}
	if _, ok := resolve.ReservedKind(name); ok || name == id {
		return nil
	}
	for s, m := range aliases {
		if _, ok := m[name]; ok && (!prefixed || s == svc) {
			return nil
		}
	}
	return rerr(problem.InvalidInput, "the "+what+" "+ref+" in config.toml is a connection's name, which can pass to another connection; write its id "+id+" or an alias of yours")
}

// localRef resolves a reference without the connection list: an alias or a connection id.
func localRef(aliases map[string]map[string]string, service, ref string) (string, error) {
	if svc, rest, ok := strings.Cut(ref, "@"); ok {
		if svc != service {
			return "", rerr(problem.InvalidInput, "account "+ref+" belongs to "+svc+", not "+service)
		}
		ref = rest
	}
	if id, ok := aliases[service][ref]; ok {
		return id, nil
	}
	if _, ok := resolve.ReservedKind(ref); ok {
		return "", rerr(problem.AccountUnknown, service+"@"+ref+" names an account by its kind, which needs the account list; sign in")
	}
	if strings.HasPrefix(ref, "con_") {
		return ref, nil
	}
	return "", rerr(problem.AccountUnknown, service+"@"+ref+" is neither an alias of this profile nor a connection id")
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
