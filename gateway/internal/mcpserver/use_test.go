package mcpserver_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/accessuse"
)

// Whoever adds a tool of kelso's own says whether it counts as use of an access. The tools depend on settings, on the view
// and on the services, so the names come from the code and not from one list.
func TestEveryToolSaysWhetherItIsUse(t *testing.T) {
	src, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	name := regexp.MustCompile(`(?m)^\s*Tool\w+\s*= "(\w+)"`)
	found := map[string]bool{}
	for _, f := range src {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range name.FindAllStringSubmatch(string(b), -1) {
			found[m[1]] = true
			if accessuse.MCPTools[m[1]] == 0 {
				t.Errorf("%s isn't in accessuse.MCPTools, or twice", m[1])
			}
		}
	}
	for n := range accessuse.MCPTools {
		if !found[n] {
			t.Errorf("%s is in accessuse.MCPTools and is no tool", n)
		}
	}
}
