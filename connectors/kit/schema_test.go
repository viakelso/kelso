package kit_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"pgregory.net/rapid"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/kit"
)

type schemaSample struct {
	Name    string            `json:"name" kelso:"summary,target" doc:"Name" jsonschema:"minLength=1,maxLength=8,pattern=^[a-z]+$"`
	Kind    string            `json:"kind,omitempty" doc:"Kind" jsonschema:"enum=a|b"`
	Count   int8              `json:"count,omitempty" doc:"Count" jsonschema:"minimum=0"`
	Size    uint16            `json:"size,omitempty" doc:"Size"`
	Ratio   float64           `json:"ratio,omitempty" doc:"Ratio" jsonschema:"maximum=1.5"`
	On      *bool             `json:"on,omitempty" doc:"On"`
	Tags    []string          `json:"tags,omitempty" doc:"Tags" jsonschema:"maxItems=2,maxLength=3"`
	Attrs   map[string]int    `json:"attrs,omitempty" doc:"Attrs"`
	When    time.Time         `json:"when,omitzero" doc:"When"`
	Blob    []byte            `json:"blob,omitempty" doc:"Blob"`
	Any     json.RawMessage   `json:"any,omitempty" doc:"Any"`
	Secret  string            `json:"secret,omitempty" kelso:"sensitive" doc:"Secret"`
	Nested  *schemaNested     `json:"nested,omitempty" doc:"Nested"`
	List    []schemaNested    `json:"list,omitempty" doc:"List"`
	Ignored string            `json:"-"`
	private string            //nolint:unused // unexported fields are not part of the schema
	ByName  map[string]string `json:"by_name,omitempty" doc:"By name"`
}

type schemaNested struct {
	X string `json:"x" doc:"X"`
}

func TestSchemaGolden(t *testing.T) {
	b, err := kit.Schema(reflect.TypeFor[schemaSample]())
	if err != nil {
		t.Fatal(err)
	}
	var v any
	_ = json.Unmarshal(b, &v)
	testkit.GoldenJSON(t, "schema_sample", v)
}

func compile(t testing.TB, schema []byte) *jsonschema.Schema {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schema))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource("op.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("op.json")
	if err != nil {
		t.Fatalf("schema does not compile as 2020-12: %v\n%s", err, schema)
	}
	return s
}

func TestSchemasCompile(t *testing.T) {
	for _, op := range append(demoConnector.Ops, kit.Op[schemaSample, schemaSample]{}) {
		d := op.Definition()
		compile(t, d.InputSchema)
		compile(t, d.OutputSchema)
	}
}

type validateSample struct {
	Name  string   `json:"name" doc:"Name" jsonschema:"minLength=1,maxLength=8"`
	Kind  string   `json:"kind,omitempty" doc:"Kind" jsonschema:"enum=a|b"`
	Count int8     `json:"count,omitempty" doc:"Count" jsonschema:"minimum=0"`
	On    *bool    `json:"on,omitempty" doc:"On"`
	Tags  []string `json:"tags,omitempty" doc:"Tags" jsonschema:"maxItems=2,maxLength=3"`
	Sub   *struct {
		X string `json:"x" doc:"X"`
	} `json:"sub,omitempty" doc:"Sub"`
}

var validateOp = kit.Op[validateSample, out1]{ID: "demo.sample.get", Version: 1, Title: "T", Summary: "S",
	Run: func(kit.Ctx, validateSample) (out1, error) { return out1{}, nil }}

// Property: the kit's validator and a standard 2020-12 validator agree on the published schema.
func TestValidatorAgreesWithSchema(t *testing.T) {
	if p := kit.CheckOp(validateOp); len(p) > 0 {
		t.Fatal(p)
	}
	s := compile(t, validateOp.Definition().InputSchema)
	str := rapid.SampledFrom([]any{"", "a", "b", "abc", "abcd", "abcdefghi", "ü", nil, 1, -1, 1.5, 300, true, []any{}, map[string]any{}})
	val := rapid.OneOf(str, rapid.Custom(func(rt *rapid.T) any { return rapid.SliceOfN(str, 0, 3).Draw(rt, "arr") }),
		rapid.Custom(func(rt *rapid.T) any {
			return rapid.MapOfN(rapid.SampledFrom([]string{"x", "y"}), str, 0, 2).Draw(rt, "obj")
		}))
	rapid.Check(t, func(rt *rapid.T) {
		in := map[string]any{}
		for _, k := range []string{"name", "kind", "count", "on", "tags", "sub", "other"} {
			if rapid.IntRange(0, 2).Draw(rt, "has_"+k) > 0 {
				in[k] = val.Draw(rt, k)
			}
		}
		raw, _ := json.Marshal(in)
		_, kitErr := validateOp.Invoke(newCtx(mThingGet, nil), raw)
		doc, _ := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		schemaErr := s.Validate(doc)
		if (kitErr == nil) != (schemaErr == nil) {
			rt.Fatalf("disagree on %s: kit %v, schema %v", raw, kitErr, schemaErr)
		}
	})
}

func TestSchemaErrors(t *testing.T) {
	if _, err := kit.Schema(reflect.TypeFor[recursive]()); err == nil || !strings.Contains(err.Error(), "recursive") {
		t.Fatal(err)
	}
	if _, err := kit.Schema(reflect.TypeFor[map[int]string]()); err == nil {
		t.Fatal("int map keys accepted")
	}
	if _, err := kit.Schema(reflect.TypeFor[dupOuter]()); err == nil {
		t.Fatal("duplicate names accepted")
	}
	type str struct {
		A int `json:"a,string"`
	}
	if _, err := kit.Schema(reflect.TypeFor[str]()); err == nil {
		t.Fatal("string option accepted")
	}
}

type dupInner struct {
	A string `json:"a"`
}

// dupOuter has two fields named "a" at different depths; encoding/json would pick one silently, the kit refuses.
type dupOuter struct {
	dupInner
	A string `json:"a"`
}
