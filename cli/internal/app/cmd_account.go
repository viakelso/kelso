package app

import (
	"context"
	"errors"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/cli/internal/profile"
	"viakelso.com/kelso/cli/internal/resolve"
)

// Accounts inside a profile (24 How an account is named, Choosing the account): local aliases stored against the
// connection id, and default accounts per service for a profile or a folder entry. Each command checks the whole
// config.toml before writing it, atomically.

func init() {
	register(&command{
		name:     "account list",
		summary:  "List the profile's accounts per service, with aliases, identities and the default that applies here",
		examples: []string{"kelso account list", "kelso account list --json", "kelso account list --folder ~/src"},
		run: func(ctx context.Context, inv *invocation) error {
			r, err := inv.resolution(ctx)
			if err != nil {
				return err
			}
			conns, err := r.Accounts.Source.Connections(ctx)
			if err != nil {
				return err
			}
			return inv.print(accountRows(*r, conns), accountColumns)
		},
	})
	register(&command{
		name:    "account alias",
		summary: "Give a connection a local alias in this profile (stored against its id, so a rename doesn't move it)",
		examples: []string{
			"kelso account alias github work github-work",
			"kelso account alias github oss con_3m9q…",
			"kelso account alias github work con_7h2k… --profile home",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "service", Required: true}, {Name: "alias", Required: true}, {Name: "account", Required: true}}},
		run:  runAccountAlias,
	})
	register(&command{
		name:    "account default",
		summary: "Set the account a service's ops use when a call names none: for the profile, or with --folder for that folder's entry",
		examples: []string{
			"kelso account default github work --folder .",
			"kelso account default github oss",
			"kelso account default jira con_… --profile acme",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "service", Required: true}, {Name: "account", Required: true}}},
		run:  runAccountDefault,
	})
}

// accountProfile is the profile an account command changes: the one resolution chooses here.
func (inv *invocation) accountProfile(ctx context.Context) (resolve.Resolved, profile.Paths, error) {
	r, err := inv.resolveLocal()
	if err != nil {
		return r, profile.Paths{}, err
	}
	if r.Rule == resolve.RuleConfigDir {
		return r, profile.Paths{}, clierr.Usage("KELSO_CONFIG_DIR names a directory outside the user config: it has no config.toml to change")
	}
	_, paths, err := inv.userConfig(ctx)
	return r, paths, err
}

// visibleConnection resolves a label or id among the service's connections the profile can see.
func (inv *invocation) visibleConnection(ctx context.Context, r resolve.Resolved, service, ref string) (resolve.Connection, error) {
	conns, err := listedConnections{inv: inv, r: r}.Connections(ctx)
	if err != nil {
		return resolve.Connection{}, err
	}
	a := resolve.Accounts{Source: resolve.StaticConnections(conns)} // no aliases: an alias names an alias, not a connection
	id, err := a.Resolve(ctx, service, ref)
	if err != nil {
		return resolve.Connection{}, resolveErr(err)
	}
	for _, c := range conns {
		if c.ID == id {
			return c, nil
		}
	}
	return resolve.Connection{}, resolveErr(&resolve.Error{Code: problem.AccountUnknown, Message: ref + " is not visible"})
}

func runAccountAlias(ctx context.Context, inv *invocation) error {
	service, alias, ref := inv.str("service"), inv.str("alias"), inv.str("account")
	if alias == "default" {
		return clierr.Usage("`default` is reserved: set the default with `kelso account default " + service + " <account>`")
	}
	if _, ok := resolve.ReservedKind(alias); ok {
		return clierr.Usage("`" + alias + "` is reserved: " + service + "@me names the account that is you, " + service + "@bot the bot account")
	}
	r, paths, err := inv.accountProfile(ctx)
	if err != nil {
		return err
	}
	c, err := inv.visibleConnection(ctx, r, service, ref)
	if err != nil {
		return err
	}
	// The alias must not name another connection already (its label or id): references would be ambiguous.
	conns, _ := listedConnections{inv: inv, r: r}.Connections(ctx)
	for _, k := range conns {
		if k.Service == service && k.ID != c.ID && (k.Label == alias || k.ID == alias) {
			return clierr.New("conflict", clierr.ExitUsage, "alias "+alias+" is the label of another "+service+" connection ("+k.ID+"); references to it would be ambiguous", "choose another alias")
		}
	}
	if err := inv.writeConfig(ctx, paths, func(cfg *profile.Config) ([]byte, func(*profile.File) bool, error) {
		return profile.SetAlias(cfg.Src, r.Profile.Name, service, alias, c.ID), func(f *profile.File) bool {
			return f.Profile[r.Profile.Name] != nil && f.Profile[r.Profile.Name].Accounts[service][alias] == c.ID
		}, nil
	}); err != nil {
		return err
	}
	inv.note("%s@%s now names %s (%s) in profile %s.", service, alias, c.ID, output.Clean(c.Label), r.Profile.Name)
	return inv.print(map[string]any{"profile": r.Profile.Name, "service": service, "alias": alias, "id": c.ID, "label": c.Label}, nil)
}

func runAccountDefault(ctx context.Context, inv *invocation) error {
	service, ref := inv.str("service"), inv.str("account")
	r, paths, err := inv.accountProfile(ctx)
	if err != nil {
		return err
	}
	// The reference must name one visible account now (aliases count): a default that names nothing would fail
	// every call. An alias, me and bot are kept as written; a connection's name is not, since it can pass to another one.
	ref = strings.TrimPrefix(ref, service+"@")
	_, own := r.Accounts.Aliases[service][ref]
	if _, kind := resolve.ReservedKind(ref); kind {
		own = true
	}
	shown := service + "@" + ref
	a := resolve.Accounts{Aliases: r.Accounts.Aliases}
	conns, lerr := listedConnections{inv: inv, r: r}.Connections(ctx)
	if lerr == nil {
		a.Source = resolve.StaticConnections(conns)
		id, err := a.Resolve(ctx, service, ref)
		if err != nil {
			return resolveErr(err)
		}
		if !own {
			ref = id
		}
	} else {
		var ce *clierr.Error
		if !errors.As(lerr, &ce) || (ce.Code != "unauthenticated" && ce.Code != string(problem.ReauthRequired)) || (!own && !strings.HasPrefix(ref, "con_")) {
			return lerr
		}
		inv.note("warning: not signed in; %s is saved without checking that it names an account", ref)
	}
	where := "profile " + r.Profile.Name
	var edit func(cfg *profile.Config) ([]byte, func(*profile.File) bool, error)
	if inv.str("_folder") != "" {
		if r.Folder == nil {
			return clierr.New("not_found", clierr.ExitNotFound, "no folder entry applies to "+r.WorkDir,
				"add one: `kelso folder add "+shellJoin([]string{r.WorkDir})+" --profile "+r.Profile.Name+"`")
		}
		edit = func(cfg *profile.Config) ([]byte, func(*profile.File) bool, error) {
			i := folderIndex(cfg, r.Folder.Dir)
			if i < 0 {
				return nil, nil, clierr.New("not_found", clierr.ExitNotFound, "the folder entry "+r.Folder.Path+" is not in config.toml", "")
			}
			m := map[string]string{}
			for k, v := range cfg.File.Folder[i].Accounts {
				m[k] = v
			}
			m[service] = ref
			src, err := profile.SetFolderAccounts(cfg.Src, i, m)
			if err != nil {
				return nil, nil, clierr.New("config", clierr.ExitUsage, err.Error(), "")
			}
			return src, func(f *profile.File) bool { return i < len(f.Folder) && f.Folder[i].Accounts[service] == ref }, nil
		}
		where = "folder " + r.Folder.Path
	} else {
		edit = func(cfg *profile.Config) ([]byte, func(*profile.File) bool, error) {
			return profile.SetAlias(cfg.Src, r.Profile.Name, service, "default", ref), func(f *profile.File) bool {
				return f.Profile[r.Profile.Name] != nil && f.Profile[r.Profile.Name].Accounts[service]["default"] == ref
			}, nil
		}
	}
	if err := inv.writeConfig(ctx, paths, edit); err != nil {
		return err
	}
	inv.note("%s ops in %s now default to %s (%s).", service, where, output.Clean(shown), ref)
	return inv.print(map[string]any{"profile": r.Profile.Name, "service": service, "default": ref, "where": where}, nil)
}

// folderIndex is the index of the folder entry whose resolved directory is dir.
func folderIndex(cfg *profile.Config, dir string) int {
	for i, e := range cfg.Entries {
		if e.Active() && e.Dir == dir {
			return i
		}
	}
	return -1
}

// writeConfig changes config.toml under its lock: edit makes the new text from the file as it is now, and ok
// confirms the edit means what was asked (a layout the text edit misread is refused rather than written).
func (inv *invocation) writeConfig(ctx context.Context, paths profile.Paths, edit func(*profile.Config) ([]byte, func(*profile.File) bool, error)) error {
	_, err := profile.Update(ctx, paths.Config, paths.Home, func(cfg *profile.Config) ([]byte, error) {
		src, ok, err := edit(cfg)
		if err != nil {
			return nil, err
		}
		c, err := profile.FromBytes(paths.Config, src, paths.Home)
		if err != nil {
			return nil, clierr.New("config", clierr.ExitUsage, "the change would make config.toml invalid: "+err.Error(), "change it with `kelso config edit`")
		}
		if ok != nil && !ok(c.File) {
			return nil, clierr.New("config", clierr.ExitUsage, profile.ErrHandEdit.Error(), "")
		}
		return src, nil
	})
	if err != nil {
		return resolveErr(err)
	}
	inv.forgetResolution()
	return nil
}
