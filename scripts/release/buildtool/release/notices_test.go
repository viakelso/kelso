package release

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestNotices(t *testing.T) {
	root := writeTree(t, map[string]string{
		"go/LICENSE":           "Go licence\n",
		"go/PATENTS":           "Go patents\n",
		"a/LICENSE":            "shared text  \r\n",
		"a/NOTICE":             "notice of a\n",
		"a/license.go":         "package a // not a licence\n",
		"a/sub/pkg/COPYING":    "a package's own licence\n",
		"a/other/LICENSE":      "of a package that is not built in\n",
		"b/LICENCE-MIT.txt":    "shared text\n",
		"n/one/package.json":   `{"name": "one", "version": "1.0.0"}`,
		"n/one/license":        "npm one\n",
		"n/two/package.json":   `{"name": "@x/two", "version": "2.0.0"}`,
		"n/two/LICENSE.md":     "npm two\n",
		"n/extra/package.json": `{"name": "extra", "version": "3.0.0"}`,
		"n/extra/LICENSE":      "npm extra\n",
	})
	line := func(mod, dir string) string {
		return fmt.Sprintf("example.test/%s\tv1.0.0\t%s\t%s\n", mod, filepath.Join(root, mod), filepath.Join(root, mod, dir))
	}
	deps, err := GoNotices([]byte(line("b", "")+line("a", "sub/pkg")+line("a", "")), filepath.Join(root, "go"))
	if err != nil {
		t.Fatal(err)
	}
	listing := fmt.Sprintf(`[{"name": "app", "version": "0.0.0", "path": "/app", "dependencies": {
		"own": {"version": "link:../own", "path": "/own", "dependencies": {"@x/two": {"version": "2.0.0", "path": %q}}},
		"one": {"version": "1.0.0", "path": %q}}}]`, filepath.Join(root, "n/two"), filepath.Join(root, "n/one"))
	npm, err := NPMNotices([]byte(listing), []string{filepath.Join(root, "n/extra")})
	if err != nil {
		t.Fatal(err)
	}
	got := string(FormatNotices([]byte("# Copied\n"), append(deps, npm...)))
	for _, want := range []string{
		"# Copied\n", "Go licence\n", "Go patents\n", "notice of a\n", "a package's own licence\n",
		"example.test/a v1.0.0 (Go): LICENSE\nexample.test/b v1.0.0 (Go): LICENCE-MIT.txt\n",
		"example.test/a v1.0.0 (Go): sub/pkg/COPYING\n",
		"one 1.0.0 (npm): license\n", "@x/two 2.0.0 (npm): LICENSE.md\n", "extra 3.0.0 (npm): LICENSE\n",
	} {
		if strings.Count(got, want) != 1 {
			t.Errorf("%q is there %d times in:\n%s", want, strings.Count(got, want), got)
		}
	}
	if n := strings.Count(got, "shared text\n"); n != 1 {
		t.Errorf("the shared text is there %d times", n)
	}
	for _, no := range []string{"not a licence", "not built in", root, "\r"} {
		if strings.Contains(got, no) {
			t.Errorf("the notices hold %q", no)
		}
	}
}

func TestNoticesRefuse(t *testing.T) {
	root := writeTree(t, map[string]string{
		"go/LICENSE": "Go\n", "bare/NOTICE": "a notice is no licence\n", "ok/LICENSE": "ok\n",
		"npm/package.json": `{"name": "bare", "version": "1.0.0"}`,
	})
	goroot := filepath.Join(root, "go")
	for name, lines := range map[string]string{
		"no licence":     "m\tv1\t" + root + "/bare\t" + root + "/bare\n",
		"outside module": "m\tv1\t" + root + "/ok\t" + root + "/bare\n",
		"short line":     "m\tv1\t" + root + "/ok\n",
		"no packages":    "",
	} {
		if _, err := GoNotices([]byte(lines), goroot); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NPMNotices([]byte(`[]`), []string{filepath.Join(root, "npm")}); err == nil {
		t.Error("an npm package without a licence was accepted")
	}
	if _, err := NPMNotices([]byte(`[{"dependencies": {"x": {"version": "1.0.0"}}}]`), nil); err == nil {
		t.Error("an npm package without a path was accepted")
	}
}
