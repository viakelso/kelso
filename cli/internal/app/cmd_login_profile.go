package app

import (
	"context"
	"path/filepath"
	"strings"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/cli/internal/profile"
	"viakelso.com/kelso/cli/internal/resolve"
	"viakelso.com/kelso/sdk/go/view"
)

// Signing in a profile (24 Signing in again): `kelso login` signs in the profile the rules choose, or the one
// --profile names (created with --gateway when it doesn't exist yet). Only the tokens change; aliases, defaults,
// folder entries and pins stay. Every device login writes a new login_id into the profile's profile.json, which
// tells its child profiles that a person signed in again.

// loginTarget is the profile a login signs in.
type loginTarget struct {
	store   config.Store
	name    string // "" for a KELSO_CONFIG_DIR directory outside profiles/
	gateway string // the profile's gateway in config.toml
	paths   profile.Paths
	cfg     *profile.Config
}

func (inv *invocation) loginTarget(ctx context.Context) (*loginTarget, error) {
	if inv.env.Getenv("KELSO_CONFIG_DIR") != "" {
		r, err := inv.resolveLocal()
		if err != nil {
			return nil, err
		}
		// A sandbox, CI or an app's hand-off: one directory, and no terminal needed. The terminal rule is defence in
		// depth; the gate is the device code a person confirms in the browser (24 Signing in again).
		if r.Rule == resolve.RuleConfigDir {
			return &loginTarget{store: config.Store{Dir: r.Client.Dir}}, nil
		}
	}
	cfg, paths, err := inv.userConfig(ctx)
	if err != nil {
		return nil, err
	}
	name := inv.str("_profile")
	if name == "" {
		name = inv.env.Getenv("KELSO_PROFILE")
	}
	t := &loginTarget{paths: paths, cfg: cfg}
	switch {
	case name != "":
	case len(cfg.File.Profile) == 0:
		name = profile.DefaultName
	default:
		r, err := inv.resolveLocal()
		if err != nil {
			return nil, err
		}
		name = r.Profile.Name
	}
	if !view.ValidProfileName(name) {
		return nil, clierr.Usage("a profile name is lower-case letters, digits, - and _ (at most 64)")
	}
	p := cfg.File.Profile[name]
	switch {
	case p == nil:
		if inv.str("gateway") == "" {
			return nil, clierr.Usage("profile " + name + " doesn't exist yet: create it with `kelso login --profile " + name + " --gateway https://…`")
		}
	case p.IsChild():
		return nil, clierr.New("child_profile", clierr.ExitUsage, "profile "+name+" is a child of "+p.Parent+"; it signs in through its parent",
			"run `kelso login --profile "+p.Parent+"` (the child renews from it)")
	default:
		t.gateway = p.Gateway
		// A profile named by --profile or KELSO_PROFILE must be allowed in this folder, as for every command.
		if _, err := inv.resolveLocal(); err != nil {
			return nil, err
		}
	}
	if !inv.interactive() {
		return nil, terminalRequired("kelso login")
	}
	t.name = name
	t.store = config.Store{Dir: config.ProfileDir(paths.UserDir, name)}
	return t, nil
}

// terminalRequired refuses a command that only a person may run (24: login, session new, profile remove and config
// edit refuse without an interactive terminal).
func terminalRequired(cmd string) error {
	return clierr.New("terminal_required", clierr.ExitDenied, cmd+" needs a person at an interactive terminal",
		"ask the user to run it")
}

// afterLogin records the sign-in in the profile: a new login_id, the profile in config.toml when it is new (or its
// gateway when it had none), and a notice that the child profiles start new work sessions.
func (inv *invocation) afterLogin(t *loginTarget, gw string) error {
	if t.name == "" {
		return nil
	}
	// config.toml as it is now, under its lock: the browser sign-in took a while, and the person may have changed
	// it meanwhile.
	created, kept := false, ""
	cfg, err := profile.Update(inv.runCtx(), t.paths.Config, t.paths.Home, func(cfg *profile.Config) ([]byte, error) {
		switch p := cfg.File.Profile[t.name]; {
		case p == nil:
			created = true
			src, err := profile.AddProfile(cfg.Src, t.name, &profile.Profile{Gateway: gw})
			if err != nil {
				return nil, err
			}
			// The only profile there was answered every command no folder entry covers (24 rule 5); a second one
			// must not take that away from the scripts and agents using it, so it becomes default_profile.
			if names := cfg.File.Names(); cfg.File.DefaultProfile == "" && len(names) == 1 {
				kept = names[0]
				src = profile.SetDefaultProfile(src, kept)
			}
			return src, nil
		case p.IsChild():
			return nil, clierr.New("child_profile", clierr.ExitUsage, "profile "+t.name+" became a child profile in config.toml during the sign-in", "")
		case p.Gateway == "":
			return profile.SetProfileKey(cfg.Src, t.name, "gateway", gw), nil
		}
		return nil, nil
	})
	if err != nil {
		return resolveErr(err)
	}
	t.cfg = cfg
	if created {
		inv.note("Profile %s added to %s.", t.name, t.paths.Config)
	}
	if kept != "" {
		inv.note("default_profile is now %s, the profile commands used until now; pass --profile %s to use the new one.",
			output.Clean(kept), output.Clean(t.name))
	}
	m, err := t.store.LoadMeta()
	if err != nil {
		return configError(err)
	}
	if m == nil {
		m = &config.Meta{Version: 1, Name: t.name, Kind: config.KindLogin}
	}
	m.LoginID = config.NewLoginID()
	if err := t.store.SaveMeta(m); err != nil {
		return configError(err)
	}
	if kids := childProfilesOf(t.cfg, t.paths.UserDir, t.name); len(kids) > 0 {
		inv.note("Child profiles %s start new work sessions at their next use.", output.Clean(strings.Join(kids, ", ")))
	}
	return nil
}

// outsideUserConfig refuses an agent directory (kelso agent token --out, agent import --out) inside the user config
// directory: profiles there are kelso's own, made by kelso login and config.toml, and an agent's directory must not
// be one of them or hold one.
func (inv *invocation) outsideUserConfig(dir string) error {
	p, err := profile.PathsFor(inv.env.Getenv)
	if err != nil {
		return nil
	}
	if rel, err := filepath.Rel(p.UserDir, dir); err == nil && (rel == "." || !strings.HasPrefix(rel, "..")) {
		return clierr.Usage("--out is inside kelso's user config directory (" + p.UserDir + "); give the agent a directory of its own elsewhere")
	}
	return nil
}
