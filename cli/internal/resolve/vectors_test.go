package resolve

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The item grammar table (api/testvectors/cli-items.json) is the contract of the CLI's parser. This checks the table
// itself: every case names a schema, has exactly one outcome, and every expected input is valid for its schema, so
// a parser that passes the table can't be held to an input the gateway would refuse.
func TestItemGrammarTable(t *testing.T) {
	raw, err := os.ReadFile("../../../api/testvectors/cli-items.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Description string                     `json:"description"`
		Schemas     map[string]json.RawMessage `json:"schemas"`
		Cases       []struct {
			Name    string            `json:"name"`
			Schema  string            `json:"schema"`
			Argv    []string          `json:"argv"`
			Input   json.RawMessage   `json:"input"`
			Error   string            `json:"error"`
			Files   map[string]string `json:"files"`
			Stdin   *string           `json:"stdin"`
			Closest string            `json:"closest"`
		} `json:"cases"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		t.Fatal(err)
	}
	compiled := map[string]*jsonschema.Schema{}
	for name, s := range f.Schemas {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(s))
		if err != nil {
			t.Fatal(err)
		}
		c := jsonschema.NewCompiler()
		if err := c.AddResource(name+".json", doc); err != nil {
			t.Fatal(err)
		}
		if compiled[name], err = c.Compile(name + ".json"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	names := map[string]bool{}
	for _, c := range f.Cases {
		if names[c.Name] {
			t.Errorf("%s: duplicate name", c.Name)
		}
		names[c.Name] = true
		s := compiled[c.Schema]
		if s == nil || len(c.Argv) == 0 {
			t.Errorf("%s: schema %q or argv missing", c.Name, c.Schema)
			continue
		}
		switch {
		case c.Input != nil && c.Error != "":
			t.Errorf("%s: both an input and an error", c.Name)
		case c.Input != nil:
			inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(c.Input))
			if err != nil {
				t.Errorf("%s: %v", c.Name, err)
			} else if err := s.Validate(inst); err != nil {
				t.Errorf("%s: the expected input is invalid: %v", c.Name, err)
			}
		case c.Error != "usage" && c.Error != "file_refused":
			t.Errorf("%s: error %q", c.Name, c.Error)
		}
		for _, a := range c.Argv {
			if strings.Contains(a, "@=") && !strings.Contains(a, "@=-") && c.Files == nil && !strings.Contains(a, "${KELSO_CONFIG_DIR}") &&
				c.Error == "" {
				t.Errorf("%s: a file item without files", c.Name)
			}
		}
	}
	if !bytes.Contains(raw, []byte(`"big": 12345678901234567890`)) {
		t.Fatal("the exact integer case lost its digits")
	}
}

// agentLine is the frozen agent catalog line: the command words, two spaces, the fields (or "-"), two spaces, the
// class (kind, then ·critical, then ·ask or ·deny).
var agentLine = regexp.MustCompile(`^([a-z][a-z0-9_-]*(?: [a-z][a-z0-9_]*)+)  ` +
	`(-|(?:\[?[a-z][a-z0-9_]*(?:=(?:<str>|<int>|<num>|<bool>|[a-z0-9_-]+(?:\|[a-z0-9_-]+)+)(?:\.\.\.)?|:=<json>)\]?)(?: \[?[a-z][a-z0-9_]*(?:=(?:<str>|<int>|<num>|<bool>|[a-z0-9_-]+(?:\|[a-z0-9_-]+)+)(?:\.\.\.)?|:=<json>)\]?)*)  ` +
	`(read|write)(·critical)?(·ask|·deny)?$`)

var agentHeader = regexp.MustCompile(`^# profile [a-z0-9][a-z0-9_-]*( \(folder [^)]+\))? · accounts: (none|[^ ]+@[^ ]+( \(default\))?(, [^ ]+@[^ ]+( \(default\))?)*( · [^ ]+@[^ ]+( \(default\))?(, [^ ]+@[^ ]+( \(default\))?)*)*)$`)

// The agent catalog golden (api/testvectors/agent-catalog.golden) is the contract of `kelso catalog`. This
// checks the golden against the line grammar and the fixture: one line per op id (its latest version), in op id
// order, with the fixture's kind; the CLI's formatter must reproduce it byte for byte.
func TestAgentCatalogGolden(t *testing.T) {
	golden, err := os.ReadFile("../../../api/testvectors/agent-catalog.golden")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../../api/testvectors/agent-catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var fix struct {
		Catalog struct {
			Ops []struct {
				ID      string   `json:"id"`
				Kind    string   `json:"kind"`
				Effects []string `json:"effects"`
			} `json:"ops"`
		} `json:"catalog"`
	}
	if err := json.Unmarshal(raw, &fix); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, op := range fix.Catalog.Ops {
		kinds[op.ID] = op.Kind
	}
	lines := strings.Split(strings.TrimSuffix(string(golden), "\n"), "\n")
	if !agentHeader.MatchString(lines[0]) {
		t.Fatalf("header %q", lines[0])
	}
	var ids []string
	for _, l := range lines[1:] {
		m := agentLine.FindStringSubmatch(l)
		if m == nil {
			t.Fatalf("line %q doesn't match the grammar", l)
		}
		id := strings.ReplaceAll(m[1], " ", ".")
		if kinds[id] != m[3] {
			t.Fatalf("%s: kind %s, fixture %s", id, m[3], kinds[id])
		}
		ids = append(ids, id)
	}
	if !slices.IsSorted(ids) || len(ids) != len(kinds) {
		t.Fatalf("ops %v, want each of %d once in order", ids, len(kinds))
	}
}
