package schemas_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"viakelso.com/kelso/api/schemas"
)

func compileDoc(t *testing.T, name string, doc []byte) *jsonschema.Schema {
	t.Helper()
	d, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource(name, d); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(name)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The view schema accepts every encoded vector of sdk/go/view and refuses the refused vectors that are JSON
// documents the schema can judge (the wire-form refusals, such as a non-canonical encoding or an unsorted list, are
// the decoder's).
func TestKelsoViewSchema(t *testing.T) {
	s := compileDoc(t, "kelso-view.v1.json", schemas.KelsoViewV1)
	raw, err := os.ReadFile("../testvectors/kelso-view.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Encode []struct {
			Name, JCS, Header string
		} `json:"encode"`
		Refused []struct {
			Name   string `json:"name"`
			Header string `json:"header"`
		} `json:"refused"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	for _, e := range f.Encode {
		if err := validate(s, e.JCS); err != nil {
			t.Errorf("%s: %v", e.Name, err)
		}
	}
	schemaRefuses := map[string]bool{
		"no-version": true, "version-2": true, "unknown-member": true, "null-list": true, "duplicate-list-entry": true,
		"bad-connection-id": true, "bad-glob": true, "pin-glob": true, "empty-pin": true, "defaults-label": true,
		"defaults-from-bad-source": true, "defaults-from-profile-implicit": true, "budget-zero": true, "budget-low": true, "budget-fraction": true,
		"note-501": true, "profile-upper": true, "profile-empty": true,
	}
	seen := 0
	for _, r := range f.Refused {
		if !schemaRefuses[r.Name] {
			continue
		}
		seen++
		b, err := base64.RawURLEncoding.DecodeString(r.Header)
		if err != nil {
			t.Fatalf("%s: %v", r.Name, err)
		}
		if err := validate(s, string(b)); err == nil {
			t.Errorf("%s: the schema accepts it", r.Name)
		}
	}
	if seen != len(schemaRefuses) {
		t.Fatalf("%d of %d refused vectors found", seen, len(schemaRefuses))
	}
}

func TestProfileDirSchema(t *testing.T) {
	s := compileDoc(t, "profile-dir.v1.json", schemas.ProfileDirV1)
	for _, dir := range []string{"valid", "invalid"} {
		files, err := filepath.Glob(filepath.Join("testdata/profile-dir", dir, "*.json"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %v", dir, err)
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			err = validate(s, string(b))
			if (err == nil) != (dir == "valid") {
				t.Errorf("%s: %v", f, err)
			}
		}
	}
}

// The config schema compiles; config.toml's examples are checked in the CLI, which holds the TOML decoder
// (cli/internal/resolve).
func TestCLIConfigSchemaCompiles(t *testing.T) {
	s := compileDoc(t, "cli-config.v1.json", schemas.CLIConfigV1)
	if err := validate(s, `{"default_profile":"home","profile":{"home":{"gateway":"https://kelso.home.example"}}}`); err != nil {
		t.Fatal(err)
	}
	if err := validate(s, `{"profile":{"home":{"gateway":"https://x","accounts":{"github":{"default":"x","bad alias":"con_a"}}}}}`); err == nil ||
		!strings.Contains(err.Error(), "bad alias") {
		t.Fatalf("bad alias: %v", err)
	}
}
