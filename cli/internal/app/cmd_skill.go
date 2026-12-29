package app

// `kelso skill install` and `kelso skill show` (24 An agent skill file): the static agent skill shipped with the CLI.

import (
	"context"
	"fmt"
	"io"
	"path/filepath"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/profile"
	"viakelso.com/kelso/cli/internal/skill"
)

func init() {
	register(&command{
		name:    "skill install",
		summary: "Write the kelso agent skill (SKILL.md) into an agent host's skills directory",
		examples: []string{
			"kelso skill install --dir ~/.claude/skills",
			"KELSO_SKILLS_DIR=~/.agents/skills kelso skill install --with-catalog",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "dir", Kind: argv.String, Help: "the skills directory (else KELSO_SKILLS_DIR, else skills_dir in config.toml); the skill goes in <dir>/kelso/"},
			{Name: "with-catalog", Kind: argv.Bool, Help: "add references/catalog.md, this profile's agent catalog, for hosts without a shell"},
		}},
		run: func(ctx context.Context, inv *invocation) error {
			dir, explicit := inv.str("dir"), true
			if dir == "" {
				dir, explicit = inv.env.Getenv("KELSO_SKILLS_DIR"), false
			}
			if dir == "" {
				// skills_dir in the user's config.toml (read as it is; nothing is migrated for it).
				if paths, err := profile.PathsFor(inv.env.Getenv); err == nil {
					cfg, err := profile.Load(paths.Config, paths.Home)
					if err != nil {
						return resolveErr(err)
					}
					if d := cfg.File.SkillsDir; d != "" {
						if dir, err = profile.ExpandHome(d, paths.Home); err != nil {
							return clierr.New("config", clierr.ExitUsage, paths.Config+": skills_dir: "+err.Error(), "fix it with `kelso config edit`")
						}
					}
				}
			}
			if dir == "" {
				return clierr.Usage("name the skills directory: --dir <dir>, KELSO_SKILLS_DIR or skills_dir in config.toml (hosts keep skills in different places)")
			}
			if !filepath.IsAbs(dir) {
				cwd, err := inv.getwd()
				if err != nil {
					return clierr.Usage("the skills directory must be an absolute path")
				}
				dir = filepath.Join(cwd, dir)
			}
			if !explicit && skill.InWorkTree(dir) {
				return clierr.New("usage", clierr.ExitUsage, "the skills directory from KELSO_SKILLS_DIR or skills_dir is inside a git work tree; kelso writes there only when --dir names it",
					clierr.ShellQuote([]string{"kelso", "skill", "install", "--dir", dir}))
			}
			files := skill.Files{"SKILL.md": skill.Versioned(Version)}
			if inv.flag("with_catalog") {
				ac, err := inv.agentCatalog(ctx)
				if err != nil {
					return err
				}
				files["references/catalog.md"] = catalogReference(ac.text())
			}
			root, err := skill.Install(dir, files)
			if err != nil {
				return clierr.New("config", clierr.ExitOther, "can't write the skill: "+err.Error(), "")
			}
			_, err = fmt.Fprintln(inv.env.Stdout, filepath.Join(root, "SKILL.md"))
			return err
		},
	})
	register(&command{
		name:     "skill show",
		summary:  "Print the kelso agent skill (SKILL.md) to place it yourself",
		examples: []string{"kelso skill show", "kelso skill show --plain"},
		run: func(_ context.Context, inv *invocation) error {
			_, err := io.WriteString(inv.env.Stdout, skill.Versioned(Version))
			return err
		},
	})
}

// catalogReference is references/catalog.md: the agent catalog as `kelso catalog` printed it when installed.
func catalogReference(catalog string) string {
	return "# kelso catalog\n\nA snapshot of `kelso catalog` for this profile, taken by `kelso skill install --with-catalog`; " +
		"run that again to refresh it. With a shell, `kelso catalog` is current.\n\n```\n" + catalog + "```\n"
}
