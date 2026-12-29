package profile

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// tree builds:
//
//	home/work/acme/api
//	home/work/acme-old
//	home/src/repo/link     -> home/work/acme   (a symlink in a cloned repository into another entry's tree)
//	home/src/repo/wl       -> home/work        (one into a parent of an entry)
//	home/work/acme/out     -> home/src         (one out of an entry)
//	home/acme              -> home/work/acme   (the user's own shortcut)
//	home/w                 -> home/work
func tree(t *testing.T) string {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	for _, d := range []string{"work/acme/api", "work/acme-old", "src/repo"} {
		must(t, os.MkdirAll(filepath.Join(home, d), 0o700))
	}
	for link, target := range map[string]string{
		"src/repo/link": "work/acme", "src/repo/wl": "work", "work/acme/out": "src", "acme": "work/acme", "w": "work",
	} {
		must(t, os.Symlink(filepath.Join(home, target), filepath.Join(home, link)))
	}
	return home
}

func entries(t *testing.T, home string, paths ...string) []Entry {
	t.Helper()
	var out []Entry
	for _, p := range paths {
		e, err := newEntry(&Folder{Path: p, Profiles: []string{"x"}}, home)
		must(t, err)
		out = append(out, e)
	}
	return out
}

func TestMatchFolder(t *testing.T) {
	home := tree(t)
	es := entries(t, home, "~/work/acme/", "$HOME/src", "~/w/acme-old")
	acme, src, old := 0, 1, 2
	j := func(p ...string) string { return filepath.Join(append([]string{home}, p...)...) }
	for name, tc := range map[string]struct {
		dir, pwd  string
		want      int
		ambiguous bool
	}{
		"inside":                      {j("work/acme/api"), j("work/acme/api"), acme, false},
		"the entry itself":            {j("work/acme"), "", acme, false},
		"a sibling with the prefix":   {j("work/acme-old"), j("work/acme-old"), old, false},
		"not covered":                 {j("work"), j("work"), -1, false},
		"dot-dot":                     {j("src/repo/../../work/acme/api"), "", acme, false},
		"trailing slash":              {j("work/acme/api") + "/", "", acme, false},
		"entry written via a symlink": {j("work/acme-old"), j("w/acme-old"), old, false},
		"repo symlink into an entry":  {j("src/repo/link"), j("src/repo/link"), acme, true},
		"repo symlink above an entry": {j("src/repo/wl/acme/api"), j("src/repo/wl/acme/api"), acme, true},
		"symlink out of an entry":     {j("work/acme/out/repo"), j("work/acme/out/repo"), src, true},
		"the user's own shortcut":     {j("acme/api"), j("acme/api"), acme, true},
		"no PWD: the real location":   {j("src/repo/link"), "", acme, false},
		"PWD names another directory": {j("src/repo/link"), j("work"), acme, false},
		"relative PWD is not usable":  {j("src/repo/link"), "src/repo/link", acme, false},
	} {
		t.Run(name, func(t *testing.T) {
			m, err := MatchFolder(es, tc.dir, tc.pwd)
			var amb errFolderAmbiguous
			if tc.ambiguous != errors.As(err, &amb) {
				t.Fatalf("err = %v, want ambiguous %v", err, tc.ambiguous)
			}
			if !tc.ambiguous && err != nil {
				t.Fatal(err)
			}
			if m.Index != tc.want {
				t.Fatalf("entry %d, want %d", m.Index, tc.want)
			}
		})
	}
}

// Case, drive letters and UNC paths are matched by identity too; they exist only on Windows (and case folding on
// macOS's default volumes), so this runs there.
func TestMatchFolderCaseAndVolumes(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		t.Skip("case-insensitive volumes, drive letters and UNC paths: Windows and macOS")
	}
	home := tree(t)
	es := entries(t, home, "~/work/acme")
	alt := filepath.Join(home, "WORK", "ACME", "api")
	if _, err := os.Stat(alt); err != nil {
		t.Skip("this volume is case-sensitive")
	}
	m, err := MatchFolder(es, alt, "")
	if err != nil || m.Index != 0 {
		t.Fatalf("%v %+v", err, m)
	}
	if runtime.GOOS == "windows" && len(home) > 2 && home[1] == ':' {
		unc := `\\localhost\` + string(home[0]) + `$` + home[2:] + `\work\acme\api`
		if _, err := os.Stat(unc); err == nil {
			if m, err := MatchFolder(es, unc, ""); err != nil || m.Index != 0 {
				t.Fatalf("UNC: %v %+v", err, m)
			}
		}
	}
}
