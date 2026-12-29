package profile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseExamples(t *testing.T) {
	root := "../../../api/schemas/testdata/cli-config"
	for _, dir := range []string{"valid", "invalid"} {
		files, _ := filepath.Glob(filepath.Join(root, dir, "*.toml"))
		if len(files) < 3 {
			t.Fatalf("%s: %d files", dir, len(files))
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			_, err = Parse(f, b)
			if (err == nil) != (dir == "valid") {
				t.Errorf("%s: %v", filepath.Base(f), err)
			}
		}
	}
}

// Refusals name the line: an unknown key, a duplicate key, an alias named default, a note over 500 characters.
func TestParseRefusalsNameTheLine(t *testing.T) {
	long := strings.Repeat("x", 501)
	for name, tc := range map[string]struct {
		src  string
		line int
		want string
	}{
		"unknown top key":     {"default_profile = \"a\"\n\n[profile.a]\ngateway = \"https://a\"\ngatway = 1\n", 5, "gatway"},
		"unknown folder key":  {"[profile.a]\ngateway = \"https://a\"\n\n[[folder]]\npath = \"/x\"\nprofiles = [\"a\"]\n\n[[folder]]\npath = \"/y\"\nprofiles = [\"a\"]\nprofile = \"a\"\n", 11, "profile"},
		"duplicate key":       {"[profile.a]\ngateway = \"https://a\"\ngateway = \"https://b\"\n", 3, "gateway"},
		"alias named default": {"[profile.a]\ngateway = \"https://a\"\n\n[profile.a.accounts.github]\ndefault = \"con_x\"\nok = \"con_y\"\n", 0, ""},
		"alias not an id":     {"[profile.a]\ngateway = \"https://a\"\n\n[profile.a.accounts.github]\nwork = \"github-work\"\n", 5, "work"},
		"note over 500":       {"[profile.a]\ngateway = \"https://a\"\n\n[[folder]]\npath = \"/x\"\nprofiles = [\"a\"]\nnote = \"" + long + "\"\n", 7, "note"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse("config.toml", []byte(tc.src))
			if tc.want == "" { // default = a connection id is a valid default reference
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			var ce *ConfigError
			if !errors.As(err, &ce) {
				t.Fatalf("err = %v", err)
			}
			if ce.Line != tc.line || !strings.Contains(ce.Error(), tc.want) {
				t.Fatalf("got %q (line %d), want line %d naming %q", ce.Error(), ce.Line, tc.line, tc.want)
			}
		})
	}
	// "default" can never be an alias: as a key it is the default reference, which must not be a table.
	if _, err := Parse("c", []byte("[profile.a]\ngateway = \"https://a\"\n[profile.a.accounts.github.default]\nx = 1\n")); err == nil {
		t.Fatal("a default table was accepted")
	}
}

func TestCheckRules(t *testing.T) {
	home := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(home, "work", "acme"), 0o700))
	must(t, os.Symlink(filepath.Join(home, "work", "acme"), filepath.Join(home, "acme-link")))
	base := "[profile.a]\ngateway = \"https://a\"\n[profile.b]\nkind = \"child\"\nparent = \"a\"\nconnections = [\"x\"]\n"
	for name, tc := range map[string]struct{ extra, want string }{
		"duplicate by tilde and $HOME": {"[[folder]]\npath = \"~/work/acme\"\nprofiles = [\"a\"]\n[[folder]]\npath = \"$HOME/work/acme/\"\nprofiles = [\"a\"]\n", "same directory"},
		"duplicate by symlink":         {"[[folder]]\npath = \"~/work/acme\"\nprofiles = [\"a\"]\n[[folder]]\npath = \"~/acme-link\"\nprofiles = [\"b\"]\n", "same directory"},
		"default not allowed":          {"[[folder]]\npath = \"~/work\"\nprofiles = [\"a\"]\ndefault = \"b\"\n", "not one of its profiles"},
		"unknown profile":              {"[[folder]]\npath = \"~/work\"\nprofiles = [\"c\"]\n", "names no profile"},
		"child of a child":             {"[profile.c]\nkind = \"child\"\nparent = \"b\"\nconnections = [\"x\"]\n", "login profile"},
		"default_profile unknown":      {"", "default_profile"},
		"relative path":                {"[[folder]]\npath = \"work\"\nprofiles = [\"a\"]\n", "absolute"},
		"other variable":               {"[[folder]]\npath = \"$WORK/acme\"\nprofiles = [\"a\"]\n", "only ~ and $HOME"},
	} {
		t.Run(name, func(t *testing.T) {
			src := base + tc.extra
			if name == "default_profile unknown" {
				src = "default_profile = \"z\"\n" + src
			}
			_, err := FromBytes("config.toml", []byte(src), home)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	// An entry whose directory doesn't exist is inactive, not an error.
	c, err := FromBytes("config.toml", []byte(base+"[[folder]]\npath = \"~/gone\"\nprofiles = [\"a\"]\n"), home)
	if err != nil || len(c.Entries) != 1 || c.Entries[0].Active() {
		t.Fatalf("inactive entry: %v %+v", err, c)
	}
}

func TestWriteRefusesInvalidAndKeepsOld(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "kelso")
	path := filepath.Join(dir, FileName)
	good := []byte("[profile.a]\ngateway = \"https://a\"\n")
	if _, err := Write(path, good, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := Write(path, []byte("[profile.a]\ngatway = 1\n"), ""); err == nil {
		t.Fatal("an invalid file was written")
	}
	b, _ := os.ReadFile(path)
	if string(b) != string(good) {
		t.Fatalf("file changed: %q", b)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	must(t, os.Chmod(path, 0o644)) //nolint:gosec // G302: on purpose
	if _, err := Load(path, ""); err == nil {
		t.Fatal("a world-readable config.toml was loaded")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
