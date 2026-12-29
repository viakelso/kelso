package manifests_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// TestSchemaFiles: the schema accepts the file support fixture (pkg/manifest/testdata/files.json: a files section,
// the transfer shorthand and object, file maps, and file routes with host and query) and refuses what pkg/manifest
// refuses at decode or lint for the same fields.
func TestSchemaFiles(t *testing.T) {
	schema := compileSchema(t)
	raw, err := os.ReadFile("../../pkg/manifest/testdata/files.json")
	if err != nil {
		t.Fatal(err)
	}
	validate := func(b []byte) error {
		inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		return schema.Validate(inst)
	}
	if err := validate(raw); err != nil {
		t.Fatalf("schema refuses the files sample: %v", err)
	}
	for name, mut := range map[string]func(map[string]any){
		"unknown transfer": func(d map[string]any) { op(d, 1)["transfer"] = "uploads" },
		"unknown cred":     func(d map[string]any) { host(d, 0)["cred"] = "maybe" },
		"host field":       func(d map[string]any) { host(d, 0)["wildcard"] = true },
		"max_hops":         func(d map[string]any) { files(d)["max_hops"] = 6 },
		"max_bytes":        func(d map[string]any) { files(d)["max_bytes"] = 104857601 },
		"binding":          func(d map[string]any) { op(d, 1)["file"].(map[string]any)["binding"] = "trust" },
		"query":            func(d map[string]any) { route(d, 2)["query"] = "raw" },
	} {
		var d map[string]any
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		mut(d)
		b, _ := json.Marshal(d)
		if validate(b) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func files(d map[string]any) map[string]any { return d["files"].(map[string]any) }
func host(d map[string]any, i int) map[string]any {
	return files(d)["hosts"].([]any)[i].(map[string]any)
}
func op(d map[string]any, i int) map[string]any { return d["ops"].([]any)[i].(map[string]any) }
func route(d map[string]any, i int) map[string]any {
	return op(d, i)["routes"].([]any)[0].(map[string]any)
}
