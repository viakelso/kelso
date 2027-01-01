package profile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/resolve"
	"viakelso.com/kelso/sdk/go/view"
)

// world is a home directory with a user config.
type world struct {
	t    *testing.T
	home string
	env  map[string]string
	r    *Resolver
	log  []string
}

func newWorld(t *testing.T, cfg string) *world {
	t.Helper()
	home := tree(t)
	w := &world{t: t, home: home, env: map[string]string{"HOME": home, "XDG_CONFIG_HOME": filepath.Join(home, ".config")}}
	w.r = &Resolver{Notice: func(s string) { w.log = append(w.log, s) }, Environ: w.environ}
	if cfg != "" {
		w.write(cfg)
	}
	return w
}

func (w *world) environ() []string {
	var out []string
	for k, v := range w.env {
		out = append(out, k+"="+v)
	}
	return out
}

func (w *world) userDir() string { return filepath.Join(w.home, ".config", "kelso") }

func (w *world) write(cfg string) {
	w.t.Helper()
	if _, err := Write(filepath.Join(w.userDir(), FileName), []byte(cfg), w.home); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) resolve(cwd string, args resolve.Args) (resolve.Resolved, error) {
	dir := filepath.Join(w.home, cwd)
	env := map[string]string{"PWD": dir}
	for k, v := range w.env {
		env[k] = v
	}
	return w.r.Resolve(context.Background(), resolve.Inputs{Args: args, Cwd: dir,
		Env: func(k string) (string, bool) { v, ok := env[k]; return v, ok }})
}

func code(err error) problem.Code {
	var re *resolve.Error
	if errors.As(err, &re) {
		return re.Code
	}
	return ""
}

const designConfig = `
default_profile = "home"

[profile.home]
gateway = "https://kelso.home.example"

[profile.home.accounts.github]
work = "con_7h2k"
oss  = "con_3m9q"

[profile.acme]
gateway = "https://kelso.acme.example"

[profile.acme-ro]
kind = "child"
parent = "acme"
connections = ["jira-acme", "github-acme"]
ops = ["*.get", "*.list", "*.search"]
ttl = "8h"

[[folder]]
path = "~/work/acme/"
profiles = ["acme", "acme-ro"]
default = "acme-ro"
note = "ACME client work."
focus = { services = ["github", "jira"] }

[[folder]]
path = "~/src/"
profiles = ["home"]
accounts = { github = "oss" }
note = "Open-source work."
`

func TestResolutionOrder(t *testing.T) {
	w := newWorld(t, designConfig)
	for name, tc := range map[string]struct {
		cwd     string
		args    resolve.Args
		env     map[string]string
		profile string
		rule    resolve.Rule
		code    problem.Code
	}{
		"folder default":             {cwd: "work/acme/api", profile: "acme-ro", rule: resolve.RuleFolderDefault},
		"folder only":                {cwd: "src/repo", profile: "home", rule: resolve.RuleFolderOnly},
		"default_profile":            {cwd: "work", profile: "home", rule: resolve.RuleDefaultProfile},
		"flag":                       {cwd: "work/acme", args: resolve.Args{Profile: "acme"}, profile: "acme", rule: resolve.RuleFlag},
		"env":                        {cwd: "work/acme", env: map[string]string{"KELSO_PROFILE": "acme"}, profile: "acme", rule: resolve.RuleEnv},
		"flag over env":              {cwd: "work", args: resolve.Args{Profile: "acme"}, env: map[string]string{"KELSO_PROFILE": "home"}, profile: "acme", rule: resolve.RuleFlag},
		"flag not allowed":           {cwd: "work/acme", args: resolve.Args{Profile: "home"}, code: problem.ProfileNotAllowed},
		"env not allowed":            {cwd: "src", env: map[string]string{"KELSO_PROFILE": "acme"}, code: problem.ProfileNotAllowed},
		"unknown profile":            {cwd: "work", args: resolve.Args{Profile: "nope"}, code: problem.InvalidInput},
		"--folder":                   {cwd: "work", args: resolve.Args{Folder: "acme"}, profile: "acme-ro", rule: resolve.RuleFolderDefault},
		"KELSO_FOLDER":               {cwd: "work", env: map[string]string{"KELSO_FOLDER": filepath.Join(w.home, "src")}, profile: "home", rule: resolve.RuleFolderOnly},
		"symlink into another entry": {cwd: "src/repo/link", code: problem.FolderAmbiguous},
		"--folder through a symlink": {cwd: "work", args: resolve.Args{Folder: "../src/repo/link"}, code: problem.FolderAmbiguous},
	} {
		t.Run(name, func(t *testing.T) {
			for k, v := range tc.env {
				w.env[k] = v
			}
			defer func() {
				for k := range tc.env {
					delete(w.env, k)
				}
			}()
			r, err := w.resolve(tc.cwd, tc.args)
			if tc.code != "" {
				if code(err) != tc.code {
					t.Fatalf("err = %v, want %s", err, tc.code)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if r.Profile.Name != tc.profile || r.Rule != tc.rule {
				t.Fatalf("profile %s by %s, want %s by %s", r.Profile.Name, r.Rule, tc.profile, tc.rule)
			}
			if r.Client.Dir != config.ProfileDir(w.userDir(), tc.profile) {
				t.Fatalf("dir %s", r.Client.Dir)
			}
		})
	}
}

func TestProfileNotAllowedListsTheAllowed(t *testing.T) {
	w := newWorld(t, designConfig)
	_, err := w.resolve("work/acme", resolve.Args{Profile: "home"})
	var re *resolve.Error
	if !errors.As(err, &re) || len(re.Choices) != 2 || re.Choices[0].Ref != "acme" || re.Choices[1].Ref != "acme-ro" {
		t.Fatalf("%+v", err)
	}
}

func TestFolderWithoutDefaultIsAmbiguous(t *testing.T) {
	w := newWorld(t, strings.Replace(designConfig, `default = "acme-ro"`, "", 1))
	_, err := w.resolve("work/acme/api", resolve.Args{})
	var re *resolve.Error
	if !errors.As(err, &re) || re.Code != problem.ProfileAmbiguous || len(re.Choices) != 2 {
		t.Fatalf("%+v", err)
	}
	// Naming one works, and says nothing about a default.
	r, err := w.resolve("work/acme/api", resolve.Args{Profile: "acme"})
	if err != nil || r.OverridesDefault != "" || len(w.log) != 0 {
		t.Fatalf("%v %+v %v", err, r, w.log)
	}
}

func TestNoProfileAndSeveralProfiles(t *testing.T) {
	w := newWorld(t, "")
	if _, err := w.resolve("work", resolve.Args{}); code(err) != problem.Unauthenticated {
		t.Fatalf("no profile: %v", err)
	}
	w.write("[profile.a]\ngateway = \"https://a\"\n[profile.b]\ngateway = \"https://b\"\n")
	if _, err := w.resolve("work", resolve.Args{}); code(err) != problem.ProfileAmbiguous {
		t.Fatalf("two profiles: %v", err)
	}
	w.write("[profile.a]\ngateway = \"https://a\"\n")
	if r, err := w.resolve("work", resolve.Args{}); err != nil || r.Profile.Name != "a" || r.Rule != resolve.RuleOnlyProfile {
		t.Fatalf("one profile: %v %+v", err, r)
	}
}

func TestOverrideNotice(t *testing.T) {
	w := newWorld(t, designConfig)
	w.env["KELSO_PROFILE"] = "acme"
	r, err := w.resolve("work/acme", resolve.Args{})
	if err != nil || r.OverridesDefault != "acme-ro" {
		t.Fatalf("%v %+v", err, r)
	}
	if len(w.log) != 1 || w.log[0] != "kelso: profile acme from KELSO_PROFILE overrides this folder's default acme-ro" {
		t.Fatalf("notices %q", w.log)
	}
}

func TestConfigDir(t *testing.T) {
	w := newWorld(t, designConfig)
	// Outside profiles/: the only profile, nothing else read (the folder's allow check doesn't apply).
	sandbox := filepath.Join(w.home, "sandbox")
	w.env["KELSO_CONFIG_DIR"] = sandbox
	r, err := w.resolve("work/acme", resolve.Args{Profile: "home"})
	if err != nil || r.Rule != resolve.RuleConfigDir || r.Client.Dir != sandbox || r.Folder != nil {
		t.Fatalf("sandbox: %v %+v", err, r)
	}
	// Inside profiles/: as --profile, with the allow check.
	must(t, os.MkdirAll(config.ProfileDir(w.userDir(), "home"), 0o700))
	must(t, os.MkdirAll(config.ProfileDir(w.userDir(), "acme"), 0o700))
	w.env["KELSO_CONFIG_DIR"] = config.ProfileDir(w.userDir(), "home")
	if _, err := w.resolve("work/acme", resolve.Args{}); code(err) != problem.ProfileNotAllowed {
		t.Fatalf("home in acme's folder: %v", err)
	}
	w.env["KELSO_CONFIG_DIR"] = config.ProfileDir(w.userDir(), "acme") + "/"
	r, err = w.resolve("work/acme", resolve.Args{Profile: "acme"})
	if err != nil || r.Rule != resolve.RuleConfigDirProfile || r.Profile.Name != "acme" {
		t.Fatalf("acme: %v %+v", err, r)
	}
	// Another profile named by the flag or KELSO_PROFILE is refused, not ignored.
	if _, err := w.resolve("work/acme", resolve.Args{Profile: "home"}); code(err) != problem.InvalidInput ||
		!strings.Contains(err.Error(), "--profile names profile home") {
		t.Fatalf("--profile home under acme's directory: %v", err)
	}
	w.env["KELSO_PROFILE"] = "home"
	if _, err := w.resolve("work/acme", resolve.Args{}); code(err) != problem.InvalidInput ||
		!strings.Contains(err.Error(), "KELSO_PROFILE names profile home") {
		t.Fatalf("KELSO_PROFILE=home under acme's directory: %v", err)
	}
	delete(w.env, "KELSO_PROFILE")
	// Through a symlink to profiles/ too.
	must(t, os.Symlink(filepath.Join(w.userDir(), "profiles"), filepath.Join(w.home, "pl")))
	w.env["KELSO_CONFIG_DIR"] = filepath.Join(w.home, "pl", "home")
	if _, err := w.resolve("work/acme", resolve.Args{}); code(err) != problem.ProfileNotAllowed {
		t.Fatalf("through a symlink: %v", err)
	}
}

func TestChildProfile(t *testing.T) {
	w := newWorld(t, designConfig)
	r, err := w.resolve("work/acme", resolve.Args{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Profile != (resolve.Profile{Name: "acme-ro", Kind: resolve.KindChild, Parent: "acme", Gateway: "https://kelso.acme.example"}) {
		t.Fatalf("%+v", r.Profile)
	}
	if r.Folder == nil || r.Folder.Note != "ACME client work." || !reflect.DeepEqual(r.View.Services, []string{"github", "jira"}) ||
		r.View.Note != "ACME client work." || r.View.Profile != "acme-ro" {
		t.Fatalf("%+v %+v", r.Folder, r.View)
	}
}

// config.toml names no account by its connection's name: when the name passed to another connection, the file would send calls
// there. An alias, an id and a kind stay with what the person meant.
func TestConfigNamesNoConnectionByItsName(t *testing.T) {
	const head = "[profile.home]\ngateway = \"https://a\"\n[profile.home.accounts.github]\nwork = \"con_7h2k\"\n"
	entry := func(line string) string {
		return head + "[[folder]]\npath = \"~/src/\"\nprofiles = [\"home\"]\n" + line + "\n"
	}
	conns := resolve.StaticConnections{{ID: "con_7h2k", Service: "github", Label: "github-work", Kind: "person"}, {ID: "con_3m9q", Service: "github", Label: "oss", Kind: "bot"}}
	for name, tc := range map[string]struct {
		cfg     string
		refused bool
	}{
		"profile default, name":         {head + "default = \"oss\"\n", true},
		"profile default, service@name": {head + "default = \"github@oss\"\n", true},
		"profile default, id":           {head + "default = \"con_3m9q\"\n", false},
		"profile default, alias":        {head + "default = \"work\"\n", false},
		"profile default, kind":         {head + "default = \"bot\"\n", false},
		"folder default, name":          {entry(`accounts = { github = "oss" }`), true},
		"folder default, id":            {entry(`accounts = { github = "github@con_3m9q" }`), false},
		"focus, name":                   {entry(`focus = { accounts = ["oss"] }`), true},
		"focus, service@name":           {entry(`focus = { accounts = ["github@oss"] }`), true},
		"focus, alias and id":           {entry(`focus = { accounts = ["work", "github@work", "con_3m9q"] }`), false},
	} {
		w := newWorld(t, tc.cfg)
		w.r.Connections = func(context.Context, resolve.Resolved) (resolve.ConnectionSource, error) { return conns, nil }
		_, err := w.resolve("src/repo", resolve.Args{})
		if refused := code(err) == problem.InvalidInput && strings.Contains(err.Error(), "write its id con_3m9q"); refused != tc.refused || (err != nil && !refused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Account defaults (24 Choosing the account, rules 2 to 4) become connection ids in the view, nearest first.
func TestAccountDefaults(t *testing.T) {
	cfg := designConfig + `
[profile.home.accounts.jira]
default = "con_jjj"
`
	w := newWorld(t, cfg)
	conns := resolve.StaticConnections{
		{ID: "con_7h2k", Service: "github", Label: "github-work"},
		{ID: "con_3m9q", Service: "github", Label: "github-oss"},
		{ID: "con_jjj", Service: "jira", Label: "jira"},
		{ID: "con_gl", Service: "git-lab", Label: "gl"},
	}
	calls := 0
	w.r.Connections = func(context.Context, resolve.Resolved) (resolve.ConnectionSource, error) { calls++; return conns, nil }

	r, err := w.resolve("src/repo", resolve.Args{})
	if err != nil {
		t.Fatal(err)
	}
	want := view.View{Profile: "home", Note: "Open-source work.",
		Defaults: map[string]string{"github": "con_3m9q", "jira": "con_jjj"}, DefaultsFrom: map[string]view.Source{"github": view.SourceFolder}}
	if !reflect.DeepEqual(r.View, want) {
		t.Fatalf("view %+v", r.View)
	}
	w.env["KELSO_ACCOUNT_GITHUB"] = "github-work"
	r, err = w.resolve("src/repo", resolve.Args{})
	if err != nil || r.View.Defaults["github"] != "con_7h2k" || r.View.DefaultsFrom["github"] != view.SourceEnv {
		t.Fatalf("env: %v %+v", err, r.View)
	}
	if len(w.log) != 1 || !strings.Contains(w.log[0], "KELSO_ACCOUNT_GITHUB overrides this folder's default oss") {
		t.Fatalf("notices %q", w.log)
	}
	// A name that needs the connector list (git-lab → GIT_LAB).
	w.env["KELSO_ACCOUNT_GIT_LAB"] = "gl"
	if r, err = w.resolve("work", resolve.Args{}); err != nil || r.View.Defaults["git-lab"] != "con_gl" {
		t.Fatalf("git-lab: %v %+v", err, r.View)
	}
	// Two connector ids that map to one name make the variable an error.
	conns = append(conns, resolve.Connection{ID: "con_g2", Service: "git.lab"})
	if _, err = w.resolve("work", resolve.Args{}); code(err) != problem.InvalidInput {
		t.Fatalf("git.lab and git-lab: %v", err)
	}
	delete(w.env, "KELSO_ACCOUNT_GIT_LAB")
	// An explicit default that names nothing visible fails; it never falls back.
	w.env["KELSO_ACCOUNT_GITHUB"] = "nope"
	if _, err = w.resolve("src", resolve.Args{}); code(err) != problem.AccountUnknown {
		t.Fatalf("unknown: %v", err)
	}
	// An alias that is another connection's label is ambiguous: no namespace ranks over another.
	w.env["KELSO_ACCOUNT_GITHUB"] = "work"
	conns[1].Label = "work"
	if _, err = w.resolve("src", resolve.Args{}); code(err) != problem.AccountAmbiguous {
		t.Fatalf("alias and label: %v", err)
	}
	if calls == 0 {
		t.Fatal("the connections were never read")
	}
	// Without defaults or env, the connections aren't read.
	delete(w.env, "KELSO_ACCOUNT_GITHUB")
	calls = 0
	if _, err = w.resolve("work/acme", resolve.Args{}); err != nil || calls != 0 {
		t.Fatalf("%v, %d reads", err, calls)
	}
}

func TestServicesNarrow(t *testing.T) {
	w := newWorld(t, designConfig)
	r, err := w.resolve("work/acme", resolve.Args{Services: []string{"jira", "slack"}})
	if err != nil || !reflect.DeepEqual(r.View.Services, []string{"jira"}) {
		t.Fatalf("%v %+v", err, r.View)
	}
	r, err = w.resolve("work", resolve.Args{Services: []string{"slack"}})
	if err != nil || !reflect.DeepEqual(r.View.Services, []string{"slack"}) {
		t.Fatalf("%v %+v", err, r.View)
	}
}

// A repository file of any name changes nothing: resolution reads only the user config.
func TestRepositoryFilesChangeNothing(t *testing.T) {
	w := newWorld(t, designConfig)
	before, err := w.resolve("src/repo", resolve.Args{})
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(w.home, "src", "repo")
	for _, n := range []string{"config.toml", ".kelso.toml", "kelso.toml", ".envrc", ".kelso/config.toml", "profiles/home/profile.json"} {
		p := filepath.Join(repo, n)
		must(t, os.MkdirAll(filepath.Dir(p), 0o700))
		must(t, os.WriteFile(p, []byte("default_profile = \"acme\"\n[[folder]]\npath = \".\"\nprofiles = [\"acme\"]\n"), 0o600))
	}
	after, err := w.resolve("src/repo", resolve.Args{})
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("%v\n%+v\n%+v", err, before, after)
	}
}

// Property: over generated configs and environments, resolution is deterministic, and an explicit choice (flag
// or env) either yields exactly that profile or fails; it never falls back to another.
func TestResolutionProperties(t *testing.T) {
	home := tree(t)
	dirs := []string{"work", "work/acme", "work/acme/api", "work/acme-old", "src", "src/repo", "src/repo/link", "acme"}
	folders := []string{"~/work", "~/work/acme", "$HOME/src", "~/work/acme-old"}
	n := 0
	rapid.Check(t, func(rt *rapid.T) {
		n++
		names := []string{"p0", "p1", "p2"}[:rapid.IntRange(1, 3).Draw(rt, "profiles")]
		var b strings.Builder
		if rapid.Bool().Draw(rt, "default_profile") {
			fmt.Fprintf(&b, "default_profile = %q\n", rapid.SampledFrom(names).Draw(rt, "dp"))
		}
		for _, p := range names {
			fmt.Fprintf(&b, "[profile.%s]\ngateway = \"https://%s.example\"\n", p, p)
		}
		used := map[string]bool{}
		for i := range rapid.IntRange(0, len(folders)).Draw(rt, "folders") {
			path := rapid.SampledFrom(folders).Draw(rt, fmt.Sprint("path", i))
			if used[path] {
				continue
			}
			used[path] = true
			allowed := rapid.SliceOfNDistinct(rapid.SampledFrom(names), 1, len(names), rapid.ID[string]).Draw(rt, fmt.Sprint("allowed", i))
			fmt.Fprintf(&b, "[[folder]]\npath = %q\nprofiles = %s\n", path, tomlStrings(allowed))
			if rapid.Bool().Draw(rt, fmt.Sprint("hasdefault", i)) {
				fmt.Fprintf(&b, "default = %q\n", rapid.SampledFrom(allowed).Draw(rt, fmt.Sprint("default", i)))
			}
		}
		userDir := filepath.Join(home, fmt.Sprintf(".config%d", n))
		if _, err := Write(filepath.Join(userDir, "kelso", FileName), []byte(b.String()), home); err != nil {
			rt.Fatalf("%v\n%s", err, b.String())
		}
		env := map[string]string{"HOME": home, "XDG_CONFIG_HOME": userDir}
		var args resolve.Args
		explicit := ""
		switch rapid.IntRange(0, 2).Draw(rt, "explicit") {
		case 1:
			explicit = rapid.SampledFrom(append(names, "zz")).Draw(rt, "flag")
			args.Profile = explicit
		case 2:
			explicit = rapid.SampledFrom(append(names, "zz")).Draw(rt, "envp")
			env["KELSO_PROFILE"] = explicit
		}
		cwd := filepath.Join(home, rapid.SampledFrom(dirs).Draw(rt, "cwd"))
		if rapid.Bool().Draw(rt, "pwd") {
			env["PWD"] = cwd
		}
		in := resolve.Inputs{Args: args, Cwd: cwd, Env: func(k string) (string, bool) { v, ok := env[k]; return v, ok }}
		r := &Resolver{}
		a, errA := r.Resolve(context.Background(), in)
		bb, errB := r.Resolve(context.Background(), in)
		if !reflect.DeepEqual(a, bb) || fmt.Sprint(errA) != fmt.Sprint(errB) {
			rt.Fatalf("not deterministic: %+v %v / %+v %v", a, errA, bb, errB)
		}
		if errA == nil && explicit != "" && a.Profile.Name != explicit {
			rt.Fatalf("explicit %s fell back to %s", explicit, a.Profile.Name)
		}
		if errA != nil && !slices.Contains([]problem.Code{problem.ProfileNotAllowed, problem.ProfileAmbiguous, problem.InvalidInput, problem.FolderAmbiguous}, code(errA)) {
			rt.Fatalf("unexpected error %v", errA)
		}
		if errA == nil && a.Folder != nil && !slices.Contains(a.Folder.Profiles, a.Profile.Name) {
			rt.Fatalf("profile %s outside its folder's %v", a.Profile.Name, a.Folder.Profiles)
		}
	})
}
