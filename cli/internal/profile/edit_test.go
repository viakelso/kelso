package profile

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/config"
)

const commented = `# my kelso config
default_profile = "home"   # used outside folders

[profile.home]
gateway = "https://kelso.home.example"

# aliases
[profile.home.accounts.github]
work = "con_7h2k"

[profile.acme]
gateway = "https://kelso.acme.example"

[[folder]]
path = "~/work/acme"
profiles = ["acme", "home"]
default = "acme"
note = "ACME."

[[folder]]
path = "~/src"
profiles = ["home"]
accounts = { github = "work" }
`

func parse(t *testing.T, home string, src []byte) *File {
	t.Helper()
	c, err := FromBytes("config.toml", src, home)
	if err != nil {
		t.Fatalf("%v\n%s", err, src)
	}
	return c.File
}

func TestEditsKeepCommentsAndValidate(t *testing.T) {
	home := tree(t)
	src := []byte(commented)

	src = SetAlias(src, "home", "github", "oss", "con_3m9q")
	src = SetAlias(src, "home", "github", "default", "oss")
	src = SetAlias(src, "home", "jira", "acme", "con_j")
	src = SetAlias(src, "home", "github", "work", "con_new")
	f := parse(t, home, src)
	if got := f.Profile["home"].Accounts; !reflect.DeepEqual(got, map[string]map[string]string{
		"github": {"work": "con_new", "oss": "con_3m9q", "default": "oss"}, "jira": {"acme": "con_j"}}) {
		t.Fatalf("accounts %v", got)
	}

	src = AddFolder(src, &Folder{Path: "~/work/acme-old", Profiles: []string{"home"}, Note: `say "hi"`})
	src, err := SetFolderAccounts(src, 1, map[string]string{"github": "oss", "jira": "acme"})
	if err != nil {
		t.Fatal(err)
	}
	src, err = SetFolderAccounts(src, 0, map[string]string{"github": "work"})
	if err != nil {
		t.Fatal(err)
	}
	f = parse(t, home, src)
	if len(f.Folder) != 3 || f.Folder[2].Note != `say "hi"` || !reflect.DeepEqual(f.Folder[1].Accounts, map[string]string{"github": "oss", "jira": "acme"}) ||
		!reflect.DeepEqual(f.Folder[0].Accounts, map[string]string{"github": "work"}) {
		t.Fatalf("folders %+v %+v %+v", f.Folder[0], f.Folder[1], f.Folder[2])
	}

	src, err = AddProfile(src, "acme-ro", &Profile{Kind: "child", Parent: "acme", Connections: []string{"jira-acme"}, TTL: "8h"})
	if err != nil {
		t.Fatal(err)
	}
	f = parse(t, home, src)
	if p := f.Profile["acme-ro"]; p == nil || p.Parent != "acme" || p.TTL != "8h" {
		t.Fatalf("acme-ro %+v", p)
	}
	for _, c := range []string{"# my kelso config", "# used outside folders", "# aliases"} {
		if !strings.Contains(string(src), c) {
			t.Fatalf("comment %q lost:\n%s", c, src)
		}
	}

	// Removing home drops it from both folders (one is left without profiles and goes), its tables and
	// default_profile; comments stay.
	src, err = RemoveProfile(src, f, "home")
	if err != nil {
		t.Fatal(err)
	}
	f = parse(t, home, src)
	if f.Profile["home"] != nil || f.DefaultProfile != "" || len(f.Folder) != 1 || !reflect.DeepEqual(f.Folder[0].Profiles, []string{"acme"}) ||
		f.Folder[0].Default != "acme" {
		t.Fatalf("after remove: %+v %+v\n%s", f, f.Folder, src)
	}
	if !strings.Contains(string(src), "# my kelso config") {
		t.Fatal(string(src))
	}
}

func TestRemoveProfileDefaultOfFolder(t *testing.T) {
	home := tree(t)
	f := parse(t, home, []byte(commented))
	src, err := RemoveProfile([]byte(commented), f, "acme")
	if err != nil {
		t.Fatal(err)
	}
	f = parse(t, home, src)
	if f.Profile["acme"] != nil || f.Folder[0].Default != "" || !reflect.DeepEqual(f.Folder[0].Profiles, []string{"home"}) {
		t.Fatalf("%+v\n%s", f.Folder[0], src)
	}
}

func TestEditsRefuseWhatTheyCantDo(t *testing.T) {
	src := []byte("[profile.a]\ngateway = \"https://a\"\n[[folder]]\npath = \"/x\"\nprofiles = [\n  \"a\",\n]\n[profile.b]\ngateway = \"https://b\"\n")
	f, err := Parse("c", src)
	if err != nil {
		t.Fatal(err)
	}
	f.Folder[0].Profiles = append(f.Folder[0].Profiles, "b")
	if _, err := RemoveProfile(src, f, "b"); !errors.Is(err, ErrHandEdit) {
		t.Fatalf("multi-line profiles: %v", err)
	}
}

// The migration of a legacy login moves the root's state files into profiles/default/ once and adds the profile to
// config.toml; running it again changes nothing.
func TestMigrateLegacyLogin(t *testing.T) {
	home := t.TempDir()
	getenv := func(k string) string {
		return map[string]string{"HOME": home, "XDG_CONFIG_HOME": filepath.Join(home, ".config"), "KELSO_KEYSTORE": "file"}[k]
	}
	p, err := PathsFor(getenv)
	if err != nil {
		t.Fatal(err)
	}
	r1 := config.Store{Dir: p.UserDir}
	if err := r1.Save(&config.Config{Gateway: "https://kelso.example.org", GatewayIdentity: "kelso-gw:x"}); err != nil {
		t.Fatal(err)
	}
	must(t, os.WriteFile(filepath.Join(p.UserDir, config.TokensFile), []byte(`{"refresh_token":"r"}`), 0o600))
	must(t, os.WriteFile(filepath.Join(p.UserDir, config.KeyFile), []byte("key"), 0o600))
	var notes []string
	for range 2 {
		cfg, err := Prepare(context.Background(), p, getenv, func(s string) { notes = append(notes, s) })
		if err != nil {
			t.Fatal(err)
		}
		if pr := cfg.File.Profile[DefaultName]; pr == nil || pr.Gateway != "https://kelso.example.org" {
			t.Fatalf("config.toml: %s", cfg.Src)
		}
	}
	if len(notes) != 1 {
		t.Fatalf("notices %q", notes)
	}
	dst := config.ProfileDir(p.UserDir, DefaultName)
	for _, n := range []string{config.ConfigFile, config.TokensFile, config.KeyFile} {
		if _, err := os.Stat(filepath.Join(p.UserDir, n)); !os.IsNotExist(err) {
			t.Fatalf("%s left at the root", n)
		}
		if _, err := os.Stat(filepath.Join(dst, n)); err != nil {
			t.Fatalf("%s not moved: %v", n, err)
		}
	}
	if c, err := (config.Store{Dir: dst}).Load(); err != nil || c.GatewayIdentity != "kelso-gw:x" {
		t.Fatalf("%v %+v", err, c)
	}
	// A file left in both places (an interrupted earlier move, then a new legacy write) stays and is reported.
	must(t, os.WriteFile(filepath.Join(p.UserDir, config.TokensFile), []byte(`{}`), 0o600))
	if _, err := Prepare(context.Background(), p, getenv, nil); err == nil || !strings.Contains(err.Error(), "remove the old ones") {
		t.Fatalf("both: %v", err)
	}
}

// The comment lines directly above the next table describe that table: removing a profile or a folder entry before it
// keeps them.
func TestRemoveProfileKeepsTheNextTablesComment(t *testing.T) {
	src := []byte("[profile.a]\ngateway = \"https://a\"\n# b is the work profile\n[profile.b]\ngateway = \"https://b\"\n" +
		"[[folder]]\npath = \"/x\"\nprofiles = [\"a\"]\n# the y folder\n[[folder]]\npath = \"/y\"\nprofiles = [\"b\"]\n")
	f, err := Parse("c", src)
	if err != nil {
		t.Fatal(err)
	}
	out, err := RemoveProfile(src, f, "a")
	if err != nil {
		t.Fatal(err)
	}
	want := "# b is the work profile\n[profile.b]\ngateway = \"https://b\"\n# the y folder\n[[folder]]\npath = \"/y\"\nprofiles = [\"b\"]\n"
	if string(out) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
}

// SetDefaultProfile replaces default_profile where it is, and otherwise puts it above the first table and the
// comments that describe that table.
func TestSetDefaultProfile(t *testing.T) {
	home := tree(t)
	src := SetDefaultProfile([]byte(commented), "acme")
	if f := parse(t, home, src); f.DefaultProfile != "acme" || strings.Count(string(src), "default_profile") != 1 {
		t.Fatalf("replace:\n%s", src)
	}
	plain := "# my kelso config\n\n# the home gateway\n[profile.home]\ngateway = \"https://kelso.home.example\"\n"
	src = SetDefaultProfile([]byte(plain), "home")
	if f := parse(t, home, src); f.DefaultProfile != "home" {
		t.Fatalf("insert:\n%s", src)
	}
	if !strings.Contains(string(src), "default_profile = \"home\"\n\n# the home gateway\n[profile.home]") {
		t.Fatalf("the table's comment moved:\n%s", src)
	}
	if src := SetDefaultProfile(nil, "home"); !strings.Contains(string(src), `default_profile = "home"`) {
		t.Fatalf("empty: %q", src)
	}
}

// Which entries wait for a person after a removal: those that would by themselves give a login they didn't before, those
// with nothing left, and those that waited already.
func TestRemoveProfileNotesAChild(t *testing.T) {
	const profiles = `[profile.acme]
gateway = "https://a.example"

[profile.home]
gateway = "https://h.example"

[profile.acme-ro]
kind = "child"
parent = "acme"

[profile.acme-rw]
kind = "child"
parent = "acme"

`
	for name, tc := range map[string]struct {
		entry, remove string
		left, removed []string // nil left: the entry is gone
	}{
		"child, parent left":    {`profiles = ["acme", "acme-ro"]`, "acme-ro", []string{"acme"}, []string{"acme-ro"}},
		"child, another login":  {`profiles = ["home", "acme-ro"]`, "acme-ro", []string{"home"}, []string{"acme-ro"}},
		"child alone":           {`profiles = ["acme-ro"]`, "acme-ro", []string{}, []string{"acme-ro"}},
		"child, a child left":   {`profiles = ["acme-rw", "acme-ro"]`, "acme-ro", []string{"acme-rw"}, nil},
		"parent, a child left":  {`profiles = ["acme", "acme-ro", "acme-rw"]`, "acme-ro", []string{"acme", "acme-rw"}, nil},
		"login was served":      {"profiles = [\"home\", \"acme-ro\"]\ndefault = \"home\"", "acme-ro", []string{"home"}, nil},
		"login was the default": {"profiles = [\"acme\", \"acme-ro\"]\ndefault = \"acme\"", "acme-ro", []string{"acme"}, []string{"acme-ro"}},
		"child was the default": {"profiles = [\"home\", \"acme-ro\"]\ndefault = \"acme-ro\"", "acme-ro", []string{"home"}, []string{"acme-ro"}},
		"login, a login left":   {`profiles = ["acme", "home"]`, "home", []string{"acme"}, nil},
		"login alone":           {`profiles = ["home"]`, "home", nil, nil},
		"login, waits already":  {"profiles = [\"home\"]\nremoved = [\"acme-ro\"]", "home", []string{}, []string{"acme-ro", "home"}},
		"second child, waiting": {"profiles = [\"acme-rw\"]\nremoved = [\"acme-ro\"]", "acme-rw", []string{}, []string{"acme-ro", "acme-rw"}},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			c, err := FromBytes("config.toml", []byte(profiles+"[[folder]]\npath = \"~/x\"\n"+tc.entry+"\n"), home)
			if err != nil {
				t.Fatal(err)
			}
			src, err := RemoveProfile(c.Src, c.File, tc.remove)
			if err != nil {
				t.Fatal(err)
			}
			c, err = FromBytes("config.toml", src, home)
			if err != nil {
				t.Fatalf("%v\n%s", err, src)
			}
			if tc.left == nil {
				if len(c.File.Folder) != 0 {
					t.Fatalf("%s", src)
				}
				return
			}
			if len(c.File.Folder) != 1 || !slices.Equal(c.File.Folder[0].Profiles, tc.left) || !slices.Equal(c.File.Folder[0].Removed, tc.removed) {
				t.Fatalf("%s", src)
			}
		})
	}
	if _, err := FromBytes("config.toml", []byte("[[folder]]\npath = \"~/x\"\nprofiles = []\n"), t.TempDir()); err == nil {
		t.Error("an entry without profiles that waits for nobody is accepted")
	}
}

// An entry rewritten as a whole goes on waiting.
func TestRenderFolderKeepsTheWait(t *testing.T) {
	src := RenderFolder(&Folder{Path: "~/x", Profiles: []string{"acme"}, Removed: []string{"acme-ro"}})
	c, err := FromBytes("config.toml", []byte("[profile.acme]\ngateway = \"https://a.example\"\n\n"+src+"\n"), t.TempDir())
	if err != nil || !slices.Equal(c.File.Folder[0].Removed, []string{"acme-ro"}) {
		t.Fatalf("%v\n%s", err, src)
	}
}
