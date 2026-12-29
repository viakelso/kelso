package profile

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/resolve"
	"viakelso.com/kelso/sdk/go/view"
)

// Per-profile settings in a folder entry (34 Config changes): what each profile sees in the folder, so a folder
// that allows two profiles can say which accounts of each.

const twoProfilesFolder = `
[profile.acme]
gateway = "https://kelso.acme.example"

[profile.acme.accounts.github]
work = "con_7h2k"

[profile.home]
gateway = "https://kelso.home.example"

[[folder]]
path = "~/work/acme"
profiles = ["acme", "home"]
default = "acme"
note = "ACME."
focus = { services = ["atlassian"] }
accounts = { atlassian = "con_j1" }

[folder.profile.acme]
focus = { accounts = ["work", "con_9a1b"] }
accounts = { github = "work" }

[folder.profile.home]
focus = { services = ["github"] }
`

func TestFolderProfileSettingsApplyToTheirProfile(t *testing.T) {
	w := newWorld(t, twoProfilesFolder)
	conns := resolve.StaticConnections{
		{ID: "con_7h2k", Service: "github", Label: "github-work"},
		{ID: "con_9a1b", Service: "atlassian", Label: "jira-acme"},
		{ID: "con_j1", Service: "atlassian", Label: "jira-home"},
	}
	w.r.Connections = func(context.Context, resolve.Resolved) (resolve.ConnectionSource, error) { return conns, nil }

	r, err := w.resolve("work/acme/api", resolve.Args{})
	if err != nil {
		t.Fatal(err)
	}
	// acme's own table replaces the entry's focus and overrides its defaults service by service.
	want := view.View{Profile: "acme", Note: "ACME.", Accounts: []string{"con_7h2k", "con_9a1b"},
		Defaults:     map[string]string{"github": "con_7h2k", "atlassian": "con_j1"},
		DefaultsFrom: map[string]view.Source{"github": view.SourceFolder, "atlassian": view.SourceFolder}}
	if !reflect.DeepEqual(r.View, want) {
		t.Fatalf("acme view %+v", r.View)
	}
	r, err = w.resolve("work/acme/api", resolve.Args{Profile: "home"})
	if err != nil {
		t.Fatal(err)
	}
	want = view.View{Profile: "home", Note: "ACME.", Services: []string{"github"},
		Defaults: map[string]string{"atlassian": "con_j1"}, DefaultsFrom: map[string]view.Source{"atlassian": view.SourceFolder}}
	if !reflect.DeepEqual(r.View, want) {
		t.Fatalf("home view %+v", r.View)
	}
}

func TestFolderProfileKeysMustBeAllowed(t *testing.T) {
	home := tree(t)
	src := strings.Replace(twoProfilesFolder, `profiles = ["acme", "home"]`, `profiles = ["acme"]`, 1)
	src = strings.Replace(src, `default = "acme"`, "", 1)
	_, err := FromBytes("config.toml", []byte(src), home)
	if err == nil || !strings.Contains(err.Error(), `folder ~/work/acme: profile."home" is not one of its profiles`) {
		t.Fatalf("err = %v", err)
	}
}

func TestReplaceFolderKeepsTheRest(t *testing.T) {
	home := tree(t)
	src := []byte("# top\n" + twoProfilesFolder + "\n# the next entry\n[[folder]]\npath = \"~/src\"\nprofiles = [\"home\"]\n")
	f := parse(t, home, src)
	next := &Folder{Path: "~/work/acme", Profiles: []string{"home", "acme"}, Default: "home", Note: "New note.",
		PerProfile: map[string]*FolderProfile{
			"acme": {Focus: &Focus{Accounts: []string{"con_9a1b"}}, Accounts: map[string]string{"atlassian": "con_9a1b"}},
		}}
	out, err := ReplaceFolder(src, f, 0, next)
	if err != nil {
		t.Fatal(err)
	}
	got := parse(t, home, out)
	if len(got.Folder) != 2 || !reflect.DeepEqual(got.Folder[0], next) || got.Folder[1].Path != "~/src" {
		t.Fatalf("folders %+v %+v\n%s", got.Folder[0], got.Folder[0].PerProfile["acme"], out)
	}
	for _, keep := range []string{"# top", "# the next entry", "[profile.acme.accounts.github]"} {
		if !strings.Contains(string(out), keep) {
			t.Fatalf("lost %q:\n%s", keep, out)
		}
	}
	// Appending writes the same layout.
	appended := AddFolder([]byte("[profile.home]\ngateway = \"https://h\"\n[profile.acme]\ngateway = \"https://a\"\n"), next)
	if g := parse(t, home, appended); !reflect.DeepEqual(g.Folder[0], next) {
		t.Fatalf("appended %+v\n%s", g.Folder[0], appended)
	}
}

// Removing a profile removes its settings in every folder entry that keeps other profiles.
func TestRemoveProfileDropsItsFolderSettings(t *testing.T) {
	home := tree(t)
	src := []byte(twoProfilesFolder)
	out, err := RemoveProfile(src, parse(t, home, src), "home")
	if err != nil {
		t.Fatal(err)
	}
	f := parse(t, home, out)
	if fe := f.Folder[0]; len(fe.Profiles) != 1 || fe.PerProfile["home"] != nil || fe.PerProfile["acme"] == nil {
		t.Fatalf("%+v\n%s", fe, out)
	}
}
