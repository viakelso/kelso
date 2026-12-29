package app

import (
	"context"
	"os"
	"path/filepath"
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

func runFolderAdd(ctx context.Context, inv *invocation) error {
	profiles := splitList(inv.str("_profile"))
	if len(profiles) == 0 {
		return clierr.Usage("--profile names the profiles allowed under the folder (comma-separated)")
	}
	_, paths, err := inv.userConfig(ctx)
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
	inv.note("Folder %s now allows %s.", output.Clean(p), output.Clean(strings.Join(profiles, ", ")))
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
