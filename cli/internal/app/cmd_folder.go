package app

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/cli/internal/profile"
)

// Folder entries (24 The user config file): a directory, the profiles allowed under it, an optional default and a
// note for agents. Nothing is ever read from the folder itself.

func init() {
	register(&command{
		name:    "folder add",
		summary: "Map a directory (and everything below it) to the profiles allowed there, with an optional default and note",
		examples: []string{
			"kelso folder add ~/work/acme --profile acme,acme-ro --default acme-ro --note \"ACME client work.\"",
			"kelso folder add ~/src --profile home",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "path", Required: true}}, Flags: []argv.Flag{
			{Name: "default", Kind: argv.String, Help: "the profile used here when none is named (one of --profile)"},
			{Name: "note", Kind: argv.String, Help: "a note for agents working here (one paragraph, at most 500 characters)"},
		}},
		run: runFolderAdd,
	})
	register(&command{
		name:     "folder list",
		summary:  "List the folder entries, their profiles and whether their directory exists",
		examples: []string{"kelso folder list", "kelso folder list --json"},
		run:      runFolderList,
	})
}

func init() {
	register(&command{
		name:    "folder confirm",
		summary: "Confirm the profiles of a folder entry after a child profile it allowed was removed (terminal only)",
		examples: []string{
			"kelso folder confirm",
			"kelso folder confirm ~/work/acme --profile acme-ro2",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "path"}}},
		run:  runFolderConfirm,
	})
}

// runFolderConfirm ends the wait of the entry that applies in the folder, with the profiles left in it or the ones named
// with --profile.
func runFolderConfirm(ctx context.Context, inv *invocation) error {
	if !inv.interactive() {
		return terminalRequired("kelso folder confirm")
	}
	cfg, paths, err := inv.userConfig(ctx)
	if err != nil {
		return err
	}
	in := inv.resolveInputs()
	if p := inv.str("path"); p != "" {
		in.Args.Folder = expandTilde(p, paths.Home)
	}
	entry, _, err := (&profile.Resolver{}).FolderEntry(ctx, in)
	if err != nil {
		return resolveErr(err)
	}
	if entry == nil {
		return clierr.New("not_found", clierr.ExitNotFound, "no folder entry applies here", "`kelso folder list` lists them")
	}
	old := entry.Folder
	if len(old.Removed) == 0 {
		inv.note("Folder %s waits for nothing.", output.Clean(old.Path))
		return inv.print(map[string]any{"path": old.Path, "profiles": old.Profiles}, nil)
	}
	e := *old
	e.Removed = nil
	if named := splitList(inv.str("_profile")); len(named) > 0 {
		e.Profiles = named
	}
	if len(e.Profiles) == 0 {
		return clierr.Usage("folder " + old.Path + " has no profile left; name the ones to allow with --profile")
	}
	for _, n := range e.Profiles {
		if cfg.File.Profile[n] == nil {
			return clierr.Usage("no profile " + n + " in config.toml; `kelso profile list` lists them")
		}
	}
	if !slices.Contains(e.Profiles, e.Default) {
		e.Default = ""
	}
	e.PerProfile = maps.Clone(old.PerProfile)
	maps.DeleteFunc(e.PerProfile, func(n string, _ *profile.FolderProfile) bool { return !slices.Contains(e.Profiles, n) })

	inv.note("%s", output.Clean(agentsGet(cfg.File, e.Profiles)))
	ok, err := inv.prompterFor(ctx, false).yes("Confirm this for folder "+output.Clean(old.Path)+"?", false)
	if err != nil {
		return err
	}
	if !ok {
		return errCancelled
	}
	if err := inv.writeConfig(ctx, paths, func(cur *profile.Config) ([]byte, func(*profile.File) bool, error) {
		i := folderIndex(cur, entry.Dir)
		if i < 0 || !reflect.DeepEqual(cur.File.Folder[i], old) {
			return nil, nil, clierr.New("conflict", clierr.ExitUsage, "the entry of folder "+old.Path+" changed in the meantime", "run it again")
		}
		src, err := profile.ReplaceFolder(cur.Src, cur.File, i, &e)
		if err != nil {
			return nil, nil, clierr.New("config", clierr.ExitUsage, err.Error(), "")
		}
		return src, func(f *profile.File) bool { return i < len(f.Folder) && len(f.Folder[i].Removed) == 0 }, nil
	}); err != nil {
		return err
	}
	inv.note("Folder %s now allows %s.", output.Clean(old.Path), output.Clean(strings.Join(e.Profiles, ", ")))
	return inv.print(map[string]any{"path": old.Path, "profiles": e.Profiles}, nil)
}

func runFolderAdd(ctx context.Context, inv *invocation) error {
	profiles := splitList(inv.str("_profile"))
	if len(profiles) == 0 {
		return clierr.Usage("--profile names the profiles allowed under the folder (comma-separated)")
	}
	cfg, paths, err := inv.userConfig(ctx)
	if err != nil {
		return err
	}
	p := inv.str("path")
	if !filepath.IsAbs(p) && !strings.HasPrefix(p, "~") {
		wd := inv.resolveInputs().Cwd
		p = filepath.Join(wd, p)
	}
	if fi, err := os.Stat(expandTilde(p, paths.Home)); err != nil || !fi.IsDir() {
		return clierr.Usage(p + " is not a directory")
	}
	p = tildePath(filepath.Clean(expandTilde(p, paths.Home)), paths.Home)
	if err := inv.writeConfig(ctx, paths, func(cfg *profile.Config) ([]byte, func(*profile.File) bool, error) {
		src := profile.AddFolder(cfg.Src, &profile.Folder{Path: p, Profiles: profiles, Default: inv.str("default"), Note: inv.str("note")})
		n := len(cfg.File.Folder)
		return src, func(f *profile.File) bool { return len(f.Folder) == n+1 && f.Folder[n].Path == p }, nil
	}); err != nil {
		return err
	}
	inv.note("Folder %s now allows %s. %s", output.Clean(p), output.Clean(strings.Join(profiles, ", ")), output.Clean(agentsGet(cfg.File, profiles)))
	return inv.print(map[string]any{"path": p, "profiles": profiles, "default": inv.str("default")}, nil)
}

func runFolderList(ctx context.Context, inv *invocation) error {
	cfg, _, err := inv.userConfig(ctx)
	if err != nil {
		return err
	}
	rows := []map[string]any{}
	for _, e := range cfg.Entries {
		row := map[string]any{"path": e.Folder.Path, "profiles": strings.Join(e.Folder.Profiles, ","), "default": e.Folder.Default,
			"active": e.Active(), "dir": e.Dir}
		if e.Folder.Note != "" {
			row["note"] = e.Folder.Note
		}
		if len(e.Folder.Removed) > 0 {
			row["removed"] = e.Folder.Removed
		}
		rows = append(rows, row)
	}
	return inv.print(rows, []output.Column{{Header: "PATH", Path: "path"}, {Header: "PROFILES", Path: "profiles"},
		{Header: "DEFAULT", Path: "default"}, {Header: "ACTIVE", Path: "active"}})
}

func expandTilde(p, home string) string {
	switch {
	case p == "~":
		return home
	case strings.HasPrefix(p, "~/"):
		return filepath.Join(home, p[2:])
	}
	return p
}

// tildePath writes a path under the home directory as ~/…, as people write config.toml.
func tildePath(p, home string) string {
	if home == "" {
		return p
	}
	if p == home {
		return "~"
	}
	if rel, err := filepath.Rel(home, p); err == nil && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) {
		return "~/" + filepath.ToSlash(rel)
	}
	return p
}
