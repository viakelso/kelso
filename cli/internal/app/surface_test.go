package app

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// cliOnly are commands that don't call one OpenAPI operation, so the document doesn't annotate them.
var cliOnly = map[string]bool{
	"logout": true, "config show": true, "version": true, "gateway repin": true, "mcp": true,
	"call": true, "ops describe": true, "audit verify": true, "audit reset": true, "audit reconcile": true,
	"describe": true, "catalog": true, "search": true, // over GET /v1/catalog
	"skill install": true, "skill show": true, // the static agent skill
	"policy apply":    true, // policy test, push and activate in one
	"verify":          true, // a downloaded release, offline (scripts/release/signing.md)
	"oauth-app setup": true, // prints the setup guide embedded in the CLI; reads discovery and the connection at most
	"mcp pin":         true, // the tool list, then the permission settings (preview, step-up, save)
	"continue":        true, // the next pages of an op's read
	"init":            true, // config.toml from the connections and catalog of each profile (34 kelso init)
	"agent pair":      true, // a device login that the agent's own config directory gets, over the login's endpoints
	"browser remove":  true, // the worker's containers and volumes on this machine's Docker
}

// notYet are commands the OpenAPI document annotates (x-kelso-cli) that the CLI doesn't implement yet: tracked as a
// follow-up. Implementing one means removing it here; the test fails on any name in neither list.
var notYet = map[string]bool{}

// TestCommandNamesFollowTheOpenAPI keeps the CLI's command names and the document's x-kelso-cli annotations (22 The
// CLI) the same surface.
func TestCommandNamesFollowTheOpenAPI(t *testing.T) {
	doc, err := os.ReadFile("../../../api/openapi/kelso.v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	annotated := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)x-kelso-cli:\s*"?kelso ([a-z <>|-]+?)"?\s*$`).FindAllStringSubmatch(string(doc), -1) {
		words := strings.Fields(m[1])
		if len(words) == 0 || strings.HasPrefix(words[0], "<") {
			continue // the generated op commands
		}
		// "approvals approve|deny" annotates two commands.
		last := words[len(words)-1]
		for _, alt := range strings.Split(last, "|") {
			annotated[strings.Join(append(words[:len(words)-1:len(words)-1], alt), " ")] = true
		}
	}
	if len(annotated) < 20 {
		t.Fatalf("found only %d annotations; is the pattern still right?", len(annotated))
	}
	registered := map[string]bool{}
	for _, c := range commands {
		registered[c.name] = true
		if !annotated[c.name] && !cliOnly[c.name] {
			t.Errorf("command %q is not an x-kelso-cli name in the OpenAPI document", c.name)
		}
		if notYet[c.name] {
			t.Errorf("command %q is implemented; remove it from notYet", c.name)
		}
	}
	var missing []string
	for name := range annotated {
		if !registered[name] && !notYet[name] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("annotated in the OpenAPI document, neither implemented nor tracked in notYet: %v", missing)
	}
}
