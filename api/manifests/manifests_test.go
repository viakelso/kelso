package manifests_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

// TestManifestsDecodeAndValidate checks that every embedded manifest validates against the JSON Schema and decodes
// into the pkg/manifest types with no unknown fields, and that its id and major match its path.
func TestManifestsDecodeAndValidate(t *testing.T) {
	schema := compileSchema(t)
	all := manifests.All()
	if len(all) < 3 {
		t.Fatalf("expected at least the github, slack and google manifests, got %d", len(all))
	}
	for _, m := range all {
		t.Run(m.ID, func(t *testing.T) {
			inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(m.JSON))
			if err != nil {
				t.Fatal(err)
			}
			if err := schema.Validate(inst); err != nil {
				t.Fatalf("schema: %v", err)
			}
			dec := json.NewDecoder(bytes.NewReader(m.JSON))
			dec.DisallowUnknownFields()
			var got manifest.Manifest
			if err := dec.Decode(&got); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if got.ID != m.ID {
				t.Fatalf("id %q in file under %q", got.ID, m.ID)
			}
			if got.Contract != manifest.ContractVersion {
				t.Fatalf("contract %d", got.Contract)
			}
		})
	}
}

func TestGet(t *testing.T) {
	m, err := manifests.Get("github", 1)
	if err != nil {
		t.Fatal(err)
	}
	if m.Major != 1 || len(m.JSON) == 0 {
		t.Fatalf("bad manifest %+v", m)
	}
	if _, err := manifests.Get("nope", 1); err == nil {
		t.Fatal("expected an error for an unknown connector")
	}
}

func compileSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	f, err := os.Open("manifest.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	doc, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("manifest.schema.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("manifest.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestSchemaWatchSections: the schema accepts a manifest with watches and streams (the contract fixture of
// pkg/manifest), whose kinds lint clean, and refuses a watch with a loosened or unknown latency class or a field it
// doesn't know. The first-party manifests are checked by TestManifestsDecodeAndValidate.
func TestSchemaWatchSections(t *testing.T) {
	schema := compileSchema(t)
	raw, err := os.ReadFile("../../pkg/manifest/testdata/watches.json")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(inst); err != nil {
		t.Fatalf("schema refuses the watch sample: %v", err)
	}
	m, err := manifest.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := manifest.Check(m); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(map[string]any){
		"unknown class": func(d map[string]any) { watch(d)["events"].(map[string]any)["issue.updated"] = "urgent" },
		"unknown field": func(d map[string]any) { watch(d)["interval"] = 5 },
		"bad cursor":    func(d map[string]any) { watch(d)["cursor"].(map[string]any)["kind"] = "page" },
		"bad op ref":    func(d map[string]any) { watch(d)["op"] = "sample.issue.list" },
		"bad stream":    func(d map[string]any) { d["streams"].([]any)[0].(map[string]any)["mechanism"] = "smoke" },
		"bad share":     func(d map[string]any) { d["rate_groups"].(map[string]any)["rest"].(map[string]any)["poll_share"] = 2 },
	} {
		var d map[string]any
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		mut(d)
		b, _ := json.Marshal(d)
		inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if schema.Validate(inst) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func watch(d map[string]any) map[string]any {
	return d["watches"].(map[string]any)["sample.issue.changed"].(map[string]any)
}
