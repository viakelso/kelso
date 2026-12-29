package resolve

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"viakelso.com/kelso/api/schemas"
)

// decodeConfig decodes config.toml as cli/internal/profile does: TOML with the chosen library (BurntSushi/toml: pure
// Go, a duplicate key is an error, MetaData.Undecoded names every key a struct decode didn't use), then the document as
// JSON against api/schemas/cli-config.v1.json, which refuses unknown keys.
func decodeConfig(t *testing.T, s *jsonschema.Schema, b []byte) error {
	t.Helper()
	var doc map[string]any
	if _, err := toml.NewDecoder(bytes.NewReader(b)).Decode(&doc); err != nil {
		return err
	}
	j, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(j))
	if err != nil {
		return err
	}
	return s.Validate(inst)
}

func TestConfigExamples(t *testing.T) {
	d, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.CLIConfigV1))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("cli-config.v1.json", d); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("cli-config.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	root := "../../../api/schemas/testdata/cli-config"
	for _, dir := range []string{"valid", "invalid"} {
		files, err := filepath.Glob(filepath.Join(root, dir, "*.toml"))
		if err != nil || len(files) < 3 {
			t.Fatalf("%s: %d files, %v", dir, len(files), err)
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			err = decodeConfig(t, s, b)
			if (err == nil) != (dir == "valid") {
				t.Errorf("%s: %v", filepath.Base(f), err)
			}
		}
	}
}

// A struct decode reports the keys it didn't use, which is how cli/internal/profile refuses an unknown key with its
// line.
func TestTOMLStrictStructDecode(t *testing.T) {
	var cfg struct {
		DefaultProfile string `toml:"default_profile"`
	}
	md, err := toml.Decode("default_profile = \"home\"\ngatway = \"x\"\n", &cfg)
	if err != nil {
		t.Fatal(err)
	}
	if u := md.Undecoded(); len(u) != 1 || u[0].String() != "gatway" {
		t.Fatalf("undecoded %v", u)
	}
	var pe toml.ParseError
	if _, err := toml.Decode("a = 1\na = 2\n", &map[string]any{}); !errors.As(err, &pe) || pe.Position.Line != 2 {
		t.Fatalf("duplicate key: %v", err)
	}
}
