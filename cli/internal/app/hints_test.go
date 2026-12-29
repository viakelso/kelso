package app

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestHintedCommandsExist: every `kelso …` command a message or hint of the CLI, the gateway or the shared packages
// names in backticks is a command the CLI has (or a group of them, `kelso audit`), so no hint sends
// the owner to a command that doesn't exist. The command is the leading lower-case words; a flag, a
// placeholder or an argument ends it.
func TestHintedCommandsExist(t *testing.T) {
	names := map[string]bool{}
	for _, c := range commands {
		names[c.name] = true
	}
	known := func(words string) bool {
		if names[words] {
			return true
		}
		for n := range names {
			if strings.HasPrefix(n, words+" ") || strings.HasPrefix(words, n+" ") {
				return true
			}
		}
		return false
	}
	mention := regexp.MustCompile("`kelso ([^`]*)`")
	word := regexp.MustCompile(`^[a-z][a-z-]*$`)
	bad := map[string][]string{}
	for _, dir := range []string{"../../../cli", "../../../gateway", "../../../pkg", "../../../api/problem", "../../../sdk/go"} {
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		err = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == "node_modules" || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			b, err := root.ReadFile(path)
			if err != nil {
				return err
			}
			var code strings.Builder // comments name design-doc commands for developers; hints are in the code
			for _, line := range strings.Split(string(b), "\n") {
				if !strings.HasPrefix(strings.TrimSpace(line), "//") {
					code.WriteString(line + "\n")
				}
			}
			for _, m := range mention.FindAllStringSubmatch(code.String(), -1) {
				var ws []string
				for _, w := range strings.Fields(m[1]) {
					if !word.MatchString(w) {
						break
					}
					ws = append(ws, w)
				}
				if len(ws) == 0 {
					continue // `kelso --help`, `kelso <connector> …`
				}
				if cmd := strings.Join(ws, " "); !known(cmd) {
					bad[cmd] = append(bad[cmd], filepath.Join(dir, path))
				}
			}
			return nil
		})
		_ = root.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	keys := make([]string, 0, len(bad))
	for k := range bad {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Errorf("`kelso %s` is named in %v but is no command", k, bad[k])
	}
}
