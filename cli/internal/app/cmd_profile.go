package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/cli/internal/profile"
	"viakelso.com/kelso/cli/internal/resolve"
)

// Profiles, child profiles' work sessions and the config file (24 Profiles). Removing a profile, starting a work
// session and editing the config are a person's acts: they refuse without an interactive terminal.

func init() {
	register(&command{
		name:     "profile list",
		summary:  "List the profiles in config.toml: kind, gateway, parent, whether signed in, and the one in use here",
		examples: []string{"kelso profile list", "kelso profile list --json"},
		run:      runProfileList,
	})
	register(&command{
		name:     "profile remove",
		summary:  "Sign a profile out, delete its directory and remove it from config.toml and its folders (terminal only)",
		examples: []string{"kelso profile remove old", "kelso profile remove old --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "name", Required: true}}},
		run:      runProfileRemove,
	})
	register(&command{
		name:     "profile init",
		summary:  "Give a child profile a login of its own within its limits, which you confirm once in the browser (terminal only)",
		examples: []string{"kelso profile init acme-ro", "kelso profile init acme-ro --ttl 48h", "kelso profile init acme-ro --lent"},
		spec: argv.Spec{Args: []argv.Arg{{Name: "name", Required: true}}, Flags: []argv.Flag{
			{Name: "ttl", Kind: argv.String, Help: "end the login after this time, used or not: a Go duration, 1m to 720h (default: it goes on until you end it, " +
				"or the profile hasn't been used for 30 days or the time that whoever runs kelso has set)"},
			{Name: "until-ended", Kind: argv.Bool, Help: "keep the login until you end it, also if the profile isn't used for a long time"},
			{Name: "lent", Kind: argv.Bool, Help: "lend the profile a part of its parent's sign-in instead: no confirmation, a new work session at least every 7 days " +
				"(`kelso session new`), and tokens that live for the profile's ttl in config.toml and renew by themselves"},
			noBrowser,
		}},
		run: runProfileInit,
	})
	register(&command{
		name:     "session new",
		summary:  "Start a new work session for a child profile (terminal only; taint and pseudonyms start over)",
		examples: []string{"kelso session new --profile acme-ro", "KELSO_PROFILE=acme-ro kelso session new"},
		run:      runSessionNew,
	})
	register(&command{
		name:     "config edit",
		summary:  "Edit config.toml in $EDITOR; it is checked before it is saved (terminal only)",
		examples: []string{"kelso config edit", "EDITOR=nano kelso config edit"},
		run:      runConfigEdit,
	})
}

func runProfileList(ctx context.Context, inv *invocation) error {
	cfg, paths, err := inv.userConfig(ctx)
	if err != nil {
		return err
	}
	here := ""
	if r, err := inv.resolveLocal(); err == nil {
		here = r.Profile.Name
	}
	rows := []map[string]any{}
	for _, n := range cfg.File.Names() {
		p := cfg.File.Profile[n]
		kind := config.KindLogin
		if p.IsChild() {
			kind = config.KindChild
		}
		st := config.Store{Dir: config.ProfileDir(paths.UserDir, n)}
		_, terr := st.Tokens().Load(ctx)
		row := map[string]any{"name": n, "kind": kind, "gateway": p.Gateway, "parent": p.Parent, "signed_in": terr == nil,
			"dir": st.Dir, "default": n == cfg.File.DefaultProfile, "here": n == here}
		if p.IsChild() {
			row["gateway"] = cfg.File.Profile[p.Parent].Gateway
			if m, err := st.LoadMeta(); err == nil && m != nil && m.Child != nil && m.Child.Session != nil {
				row["session"], row["lent"] = m.Child.Session.WSID, m.Child.Own == nil
			}
		}
		rows = append(rows, row)
	}
	return inv.print(rows, []output.Column{{Header: "NAME", Path: "name"}, {Header: "KIND", Path: "kind"},
		{Header: "PARENT", Path: "parent"}, {Header: "GATEWAY", Path: "gateway"}, {Header: "SIGNED IN", Path: "signed_in"},
		{Header: "HERE", Path: "here"}})
}

// confirmName asks the person to type name.
func (inv *invocation) confirmName(ctx context.Context, prompt, name string) error {
	inv.note("%s Type %s to confirm:", prompt, name)
	line, err := readLineContext(ctx, inv.env.Stdin)
	if err != nil {
		return err
	}
	if strings.TrimSpace(line) != name {
		return clierr.New("cancelled", clierr.ExitDenied, "not confirmed; nothing changed", "")
	}
	return nil
}

func runProfileRemove(ctx context.Context, inv *invocation) error {
	name := inv.str("name")
	if !inv.interactive() {
		return terminalRequired("kelso profile remove")
	}
	cfg, paths, err := inv.userConfig(ctx)
	if err != nil {
		return err
	}
	if cfg.File.Profile[name] == nil {
		return clierr.New("not_found", clierr.ExitNotFound, "no profile "+name+" in config.toml", "`kelso profile list` lists them")
	}
	var kids []string
	for _, n := range cfg.File.Names() {
		if p := cfg.File.Profile[n]; p.IsChild() && p.Parent == name {
			kids = append(kids, n)
		}
	}
	if len(kids) > 0 {
		return clierr.New("conflict", clierr.ExitUsage, "profile "+name+" is the parent of "+strings.Join(kids, ", "), "remove those first")
	}
	src, err := profile.RemoveProfile(cfg.Src, cfg.File, name)
	if err != nil {
		return clierr.New("config", clierr.ExitUsage, err.Error(), "")
	}
	if _, err := profile.FromBytes(paths.Config, src, paths.Home); err != nil {
		return clierr.New("config", clierr.ExitUsage, "removing it would make config.toml invalid: "+err.Error(), "change it with `kelso config edit`")
	}
	if err := inv.confirmName(ctx, fmt.Sprintf("Remove profile %s: sign it out, delete %s and remove it from config.toml and its folders?%s",
		name, config.ProfileDir(paths.UserDir, name), afterChild(cfg.File, name)), name); err != nil {
		return err
	}
	// config.toml first, under its lock and from the file as it is now: a profile it still names keeps its
	// directory.
	next, err := profile.Update(ctx, paths.Config, paths.Home, func(cur *profile.Config) ([]byte, error) {
		if cur.File.Profile[name] == nil {
			return nil, nil
		}
		src, err := profile.RemoveProfile(cur.Src, cur.File, name)
		if err != nil {
			return nil, clierr.New("config", clierr.ExitUsage, err.Error(), "")
		}
		return src, nil
	})
	if err != nil {
		return resolveErr(err)
	}
	for _, fe := range next.File.Folder {
		if slices.Contains(fe.Removed, name) {
			inv.note("Folder %s allowed %s. kelso chooses no profile there until you run `%s`.", output.Clean(fe.Path), name,
				output.Clean(confirmCommand(fe)))
		}
	}
	dir := config.ProfileDir(paths.UserDir, name)
	st := config.Store{Dir: dir}
	revoked := false
	if _, err := st.Tokens().Load(ctx); err == nil {
		if s, err := inv.openStoreWith(st, nil, nil); err == nil {
			if err := s.client.Revoke(ctx); err != nil {
				inv.note("warning: the gateway did not confirm the revocation; the local tokens are deleted")
			} else {
				revoked = true
			}
		}
	}
	if m, err := st.LoadMeta(); err == nil && m != nil && m.Child != nil && m.Child.Own != nil {
		// Its agent belongs to the person, not to the parent's sign-in, and would stay in their list.
		c := &child{name: name, store: st, parentStore: config.Store{Dir: config.ProfileDir(paths.UserDir, m.Child.Parent)}}
		if err := inv.removeOtherLogins(ctx, c, ""); err != nil {
			inv.note("Agent %s of the profile is still registered; remove it with `kelso agent remove %s` (%v).", m.Child.Own.Agent, m.Child.Own.Agent, err)
		}
	}
	_ = inv.keystore(st).Delete()
	if err := removeProfileDir(paths.UserDir, dir); err != nil {
		return err
	}
	return inv.print(map[string]any{"removed": name, "revoked": revoked}, nil)
}

// afterChild says what applies where no folder entry does once the child name is removed, "" when that gives no more than now.
func afterChild(f *profile.File, name string) string {
	if !f.Profile[name].IsChild() {
		return ""
	}
	now, then := profile.Elsewhere(f, name)
	switch {
	case then != "" && then != now && !f.Profile[then].IsChild():
		return " Where no folder entry applies, agents and commands then get " + then + "."
	case then == "" && now == name:
		return " Where no folder entry applies, kelso then chooses no profile."
	}
	return ""
}

// confirmCommand is the command that ends the wait of folder entry f, as a person types it.
func confirmCommand(f *profile.Folder) string {
	s := "kelso folder confirm " + shellPath(f.Path)
	if args := profile.ConfirmArgs(f); len(args) > 0 {
		s += " " + shellJoin(args)
	}
	return s
}

// removeProfileDir deletes a profile's directory, which must be a real directory directly under profiles/.
func removeProfileDir(userDir, dir string) error {
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() || filepath.Dir(dir) != filepath.Join(userDir, config.ProfilesDir) {
		return clierr.New("config", clierr.ExitOther, dir+" is not a profile directory; remove it by hand", "")
	}
	return os.RemoveAll(dir)
}

func runProfileInit(ctx context.Context, inv *invocation) error {
	name := inv.str("name")
	if !inv.interactive() {
		return terminalRequired("kelso profile init")
	}
	if err := inv.allowedHere(ctx, name); err != nil {
		return err
	}
	opt := mintOptions{confirm: true}
	ttl, kept := inv.str("ttl"), inv.flag("until_ended")
	switch {
	case inv.flag("lent") && (ttl != "" || kept):
		return clierr.Usage("--ttl and --until-ended are for a login of the profile's own; what is lent has the ttl of config.toml")
	case ttl != "" && kept:
		return clierr.Usage("--ttl and --until-ended exclude each other")
	case !inv.flag("lent"):
		if d, err := time.ParseDuration(ttl); ttl != "" && (err != nil || d <= 0) {
			return clierr.Usage("--ttl takes a duration like 48h")
		}
		opt.own = &config.OwnLogin{TTL: ttl, UntilEnded: kept}
	}
	return inv.mintNow(ctx, name, opt)
}

// allowedHere resolves the profile as if --profile named it: it must be allowed in this folder (and agree with
// KELSO_CONFIG_DIR), as for every command that runs as a profile.
func (inv *invocation) allowedHere(ctx context.Context, name string) error {
	in := inv.resolveInputs()
	in.Args.Profile = name
	if _, err := inv.resolverFor(false).Resolve(ctx, in); err != nil {
		return resolveErr(err)
	}
	return nil
}

func runSessionNew(ctx context.Context, inv *invocation) error {
	if !inv.interactive() {
		return terminalRequired("kelso session new")
	}
	r, err := inv.resolveLocal()
	if err != nil {
		return err
	}
	if r.Profile.Kind != resolve.KindChild || r.Rule == resolve.RuleConfigDir {
		return clierr.Usage("profile " + orNone(r.Profile.Name) + " is not a child profile; `kelso session new --profile <child>` starts a child's work session")
	}
	opt := mintOptions{newSession: true}
	if m, err := (config.Store{Dir: r.Client.Dir}).LoadMeta(); err == nil && m != nil && m.Child != nil {
		opt.own = m.Child.Own // its session belongs to its login: a new one comes with a new login, which the person confirms
	}
	return inv.mintNow(ctx, r.Profile.Name, opt)
}

// mintNow mints a child profile at a person's request and saves its tokens, closing the session it leaves.
func (inv *invocation) mintNow(ctx context.Context, name string, opt mintOptions) error {
	c, meta, err := inv.mintChildNow(ctx, name, opt)
	if err != nil {
		return err
	}
	out := map[string]any{"profile": name, "parent": c.parentName, "connections": meta.Child.Connections, "lent": meta.Child.Own == nil}
	if meta.Child.Session != nil {
		out["session"] = meta.Child.Session.WSID
	}
	return inv.print(out, nil)
}

// mintChildNow is mintNow without its output: it returns the child and its profile.json as minted.
func (inv *invocation) mintChildNow(ctx context.Context, name string, opt mintOptions) (*child, *config.Meta, error) {
	c, err := inv.childOf(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	old, _ := c.store.LoadMeta()
	if _, err := inv.prepareChild(c); err != nil {
		return nil, nil, err
	}
	opt.replaces = true
	toks, err := inv.mintChild(ctx, c, opt)
	if err != nil {
		return nil, nil, err
	}
	if err := saveChildTokens(ctx, c, toks); err != nil {
		// Nothing here can use the login any more, nor the one before, whose tokens are gone.
		if opt.own != nil {
			ctx, cancel := cleanup(ctx)
			defer cancel()
			if err := inv.removeOtherLogins(ctx, c, ""); err != nil {
				inv.note("The login of profile %s was made but not saved; `kelso agent list` shows it and `kelso agent remove` ends it (%v).", name, err)
			} else {
				inv.note("The login of profile %s was made but not saved; it is removed again.", name)
			}
		}
		return nil, nil, configError(err)
	}
	meta, _ := c.store.LoadMeta()
	if opt.newSession && old != nil && old.Child != nil && old.Child.Session != nil && meta != nil && meta.Child.Session != nil &&
		old.Child.Session.WSID != meta.Child.Session.WSID {
		if parent, err := inv.openStoreWith(c.parentStore, nil, nil); err == nil {
			_, _ = parent.api().CloseSessionWithResponse(ctx, old.Child.Session.WSID) // best effort: it ends by itself
		}
	}
	if meta == nil || meta.Child == nil {
		return nil, nil, clierr.New("config", clierr.ExitOther, "profile "+name+" has no profile.json after minting", "")
	}
	own := meta.Child.Own
	if own != nil || old != nil && old.Child != nil && old.Child.Own != nil {
		keep := ""
		if own != nil {
			keep = own.Agent
		} else if parent, err := inv.openStoreWith(c.parentStore, nil, nil); err == nil {
			if key, err := inv.childKey(c); err == nil {
				keep, _ = inv.childAgent(ctx, parent, name, key)
			}
		}
		if err := inv.removeOtherLogins(ctx, c, keep); err != nil {
			inv.note("warning: the previous login of profile %s may still work; `kelso agent list` shows it and `kelso agent remove` ends it (%v).", name, err)
		}
	}
	return c, meta, nil
}

func runConfigEdit(ctx context.Context, inv *invocation) error {
	if !inv.interactive() {
		return terminalRequired("kelso config edit")
	}
	cfg, paths, err := inv.userConfig(ctx)
	if err != nil {
		var ce *clierr.Error
		if !errors.As(err, &ce) || ce.Code != "config" {
			return err
		}
		// An invalid file is what one edits: start from its bytes.
		b, rerr := config.ReadPrivateFile(paths.Config, 1<<20)
		if rerr != nil {
			return err
		}
		cfg = &profile.Config{Src: b}
	}
	editor := inv.env.Getenv("VISUAL")
	if editor == "" {
		editor = inv.env.Getenv("EDITOR")
	}
	if editor == "" {
		editor = "vi"
		if runtime.GOOS == "windows" {
			editor = "notepad"
		}
	}
	if err := os.MkdirAll(paths.UserDir, 0o700); err != nil {
		return configError(err)
	}
	tmp, err := os.CreateTemp(paths.UserDir, ".config-edit-*.toml")
	if err != nil {
		return configError(err)
	}
	name := tmp.Name()
	keep := false // the edited copy outlives the command when it couldn't be saved
	defer func() {
		if !keep {
			_ = os.Remove(name)
		}
	}()
	if _, err := tmp.Write(cfg.Src); err != nil {
		_ = tmp.Close()
		return configError(err)
	}
	if err := tmp.Close(); err != nil {
		return configError(err)
	}
	for {
		if err := runEditor(ctx, editor, name); err != nil {
			return clierr.New("editor_failed", clierr.ExitOther, "the editor failed: "+output.Clean(err.Error()), "set EDITOR")
		}
		b, err := os.ReadFile(name) //nolint:gosec // G304: the temporary copy this command made
		if err != nil {
			return configError(err)
		}
		if string(b) == string(cfg.Src) {
			inv.note("No changes.")
			return nil
		}
		err = saveEdited(ctx, paths, cfg.Src, b)
		if errors.Is(err, errConfigChanged) {
			keep = true
			return clierr.New("conflict", clierr.ExitUsage, "config.toml changed while it was open in the editor; nothing was saved",
				"your edited copy is "+name+"; run `kelso config edit` again and carry your change over")
		}
		if err != nil {
			inv.note("%v", err)
			inv.note("Edit again? [Y/n]")
			line, rerr := readLineContext(ctx, inv.env.Stdin)
			if rerr != nil || strings.EqualFold(strings.TrimSpace(line), "n") {
				return clierr.New("config", clierr.ExitUsage, "config.toml is unchanged: "+err.Error(), "")
			}
			continue
		}
		inv.note("Saved %s.", paths.Config)
		return nil
	}
}

// errConfigChanged: config.toml is no longer what the editor started from.
var errConfigChanged = errors.New("config.toml changed")

// saveEdited writes the edited config.toml under the file's lock, only while the file is still the one the edit
// started from (orig), so a change another kelso command made meanwhile isn't overwritten.
func saveEdited(ctx context.Context, paths profile.Paths, orig, edited []byte) error {
	unlock, err := config.Lock(ctx, filepath.Join(paths.UserDir, profile.LockFile))
	if err != nil {
		return err
	}
	defer unlock()
	cur, err := config.ReadPrivateFile(paths.Config, 1<<20)
	if errors.Is(err, fs.ErrNotExist) {
		cur, err = nil, nil
	}
	if err != nil {
		return err
	}
	if string(cur) != string(orig) {
		return errConfigChanged
	}
	_, err = profile.Write(paths.Config, edited, paths.Home)
	return err
}

// runEditor runs the editor on the terminal (the command line is split on spaces, as git does with core.editor's
// simple form).
func runEditor(ctx context.Context, editor, file string) error {
	parts := strings.Fields(editor)
	cmd := exec.CommandContext(ctx, parts[0], append(parts[1:], file)...) //nolint:gosec // G204: the user's own $EDITOR
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
