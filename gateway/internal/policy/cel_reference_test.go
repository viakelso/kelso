package policy

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strconv"
	"testing"
)

// The web admin's condition reference (web/apps/admin/src/lib/cel-reference.json) is written by hand for people;
// this keeps it true: it names every field a when can read and nothing else, and every example compiles.
const celReferencePath = "../../../web/apps/admin/src/lib/cel-reference.json"

type celReference struct {
	Variables []struct{ Name, Type, Doc string }
	Examples  []struct{ Title, Expr, Outcome string }
}

// celFields lists the dotted fields of the CEL view of the descriptor, from the structs' cel tags.
func celFields() []string {
	objects := map[string]reflect.Type{
		"connection": reflect.TypeFor[celConnection](), "op": reflect.TypeFor[celOp](), "http": reflect.TypeFor[celHTTP](),
		"graphql": reflect.TypeFor[celGraphQL](), "mcp": reflect.TypeFor[celMCP](), "principal": reflect.TypeFor[celPrincipal](),
		"session": reflect.TypeFor[celSession](), "ctx": reflect.TypeFor[celCtx](),
	}
	var out []string
	var walk func(prefix string, t reflect.Type)
	walk = func(prefix string, t reflect.Type) {
		for i := range t.NumField() {
			f := t.Field(i)
			name := prefix + "." + f.Tag.Get("cel")
			if f.Type.Kind() == reflect.Struct {
				walk(name, f.Type)
				continue
			}
			out = append(out, name)
		}
	}
	for _, v := range celVariables {
		if v == hiddenTargets {
			continue
		}
		if t, ok := objects[v]; ok {
			walk(v, t)
			continue
		}
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

func readCELReference(t *testing.T) celReference {
	t.Helper()
	b, err := os.ReadFile(celReferencePath)
	if err != nil {
		t.Fatal(err)
	}
	var r celReference
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCELReferenceNamesEveryField(t *testing.T) {
	r := readCELReference(t)
	var names []string
	for _, v := range r.Variables {
		if v.Doc == "" || v.Type == "" {
			t.Errorf("%s: no type or text", v.Name)
		}
		names = append(names, v.Name)
	}
	slices.Sort(names)
	if want := celFields(); !slices.Equal(names, want) {
		t.Errorf("the reference names\n%v\nthe CEL view has\n%v", names, want)
	}
}

func TestCELReferenceExamplesCompile(t *testing.T) {
	r := readCELReference(t)
	if len(r.Examples) == 0 {
		t.Fatal("no examples")
	}
	for _, e := range r.Examples {
		// The same wrapper the editor's condition field checks with (lib/policy.ts conditionProbe).
		src := "version: 1\nrules:\n  - id: condition\n    match: { tier: [op] }\n    outcome: " + e.Outcome + "\n    when: " + strconv.Quote(e.Expr) + "\n"
		if _, _, err := parseNamed([]byte(src)); err != nil {
			t.Errorf("%s: %v", e.Title, err)
		}
	}
}
