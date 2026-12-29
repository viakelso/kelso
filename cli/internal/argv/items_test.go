package argv

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type itemCase struct {
	Name    string            `json:"name"`
	Schema  string            `json:"schema"`
	Argv    []string          `json:"argv"`
	Input   json.RawMessage   `json:"input"`
	Error   string            `json:"error"`
	Files   map[string]string `json:"files"`
	Stdin   *string           `json:"stdin"`
	Closest string            `json:"closest"`
}

type itemTable struct {
	Schemas map[string]map[string]any `json:"schemas"`
	Cases   []itemCase                `json:"cases"`
}

func loadItemTable(t testing.TB) itemTable {
	t.Helper()
	raw, err := os.ReadFile("../../../api/testvectors/cli-items.json")
	if err != nil {
		t.Fatal(err)
	}
	var tab itemTable
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&tab); err != nil {
		t.Fatal(err)
	}
	return tab
}

// canonical re-encodes a JSON value with exact numbers, so 412 and json.Number("412") compare equal.
func canonical(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	out, err := decodeJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The item cases of the shared table (api/testvectors/cli-items.json) that need no flags or --input (the CLI's tests
// run the whole table through `kelso`): the parser alone must give each expected input or a usage error.
func TestItemTable(t *testing.T) {
	tab := loadItemTable(t)
	n := 0
	for _, c := range tab.Cases {
		if c.Error == "file_refused" || strings.HasPrefix(c.Argv[0], "--") || hasFlag(c.Argv) {
			continue
		}
		n++
		t.Run(c.Name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range c.Files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var stdin *Once
			if c.Stdin != nil {
				stdin = NewOnce(strings.NewReader(*c.Stdin))
			} else {
				stdin = NewOnce(strings.NewReader(""))
			}
			opt := Options{Stdin: stdin, ReadFile: func(p string) ([]byte, error) {
				b, err := os.ReadFile(filepath.Join(dir, p))
				if err != nil {
					return nil, &UsageError{Msg: "cannot read"}
				}
				return b, nil
			}}
			got, err := ParseItems(tab.Schemas[c.Schema], c.Argv, opt)
			if c.Error != "" {
				var ue *UsageError
				if !errors.As(err, &ue) {
					t.Fatalf("want a usage error, got %v %v", got, err)
				}
				if c.Closest != "" && !strings.Contains(ue.Msg, "did you mean "+c.Closest+"?") {
					t.Fatalf("no closest key: %s", ue.Msg)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want, err := decodeJSON(c.Input)
			if err != nil {
				t.Fatal(err)
			}
			if g := canonical(t, got.Values); !reflect.DeepEqual(g, want) {
				t.Fatalf("got %v, want %v", g, want)
			}
		})
	}
	if n < 40 {
		t.Fatalf("only %d cases ran", n)
	}
}

func hasFlag(args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			return true
		}
	}
	return false
}

func TestItemDetails(t *testing.T) {
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"a=b":   map[string]any{"type": "string"},
		"tags":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"meta":  map[string]any{"type": "object", "properties": map[string]any{"x": map[string]any{"type": "integer"}}},
		"n":     map[string]any{"type": "number", "exclusiveMinimum": 0},
		"maybe": map[string]any{"oneOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "integer"}}},
		"free":  map[string]any{},
	}}
	ok := func(args ...string) map[string]any {
		t.Helper()
		r, err := ParseItems(schema, args, Options{Stdin: NewOnce(nil)})
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return canonical(t, r.Values).(map[string]any)
	}
	bad := func(args ...string) string {
		t.Helper()
		_, err := ParseItems(schema, args, Options{Stdin: NewOnce(nil)})
		var ue *UsageError
		if !errors.As(err, &ue) {
			t.Fatalf("%v: want a usage error, got %v", args, err)
		}
		return ue.Msg
	}
	if v := ok(`a\=b=c=d`); v["a=b"] != "c=d" {
		t.Fatalf("escaped key: %v", v)
	}
	if v := ok("tags:=[\"x\",\"y\"]"); len(v["tags"].([]any)) != 2 {
		t.Fatalf("whole array: %v", v)
	}
	if v := ok("tags=x", `tags:="y"`); len(v["tags"].([]any)) != 2 {
		t.Fatalf("an element by JSON: %v", v)
	}
	if v := ok("maybe=x", "free=@x"); v["maybe"] != "x" || v["free"] != "@x" {
		t.Fatalf("scalar oneOf and an untyped property take text: %v", v)
	}
	bad(`tags:=["x"]`, "tags=y")
	bad("tags=y", `tags:=["x"]`)
	bad("meta.x=1", `meta:={"x":2}`)
	bad(`meta:={"x":2}`, "meta.x=1")
	bad("meta.x=1", "meta.x=2")
	bad("n=0")
	bad("n=x")
	bad("tags.x=1")
	bad("meta.y=1")
	if msg := bad("kelso_pat_" + strings.Repeat("s", 70) + "=1"); strings.Contains(msg, "kelso_pat_ssss") {
		t.Fatalf("a long key is echoed: %s", msg)
	}
	if msg := bad("meta.y=1"); !strings.Contains(msg, "x") {
		t.Fatalf("nested unknown keys list the valid ones: %s", msg)
	}
	// Stdin is read once.
	stdin := NewOnce(strings.NewReader("hi"))
	if _, err := ParseItems(schema, []string{"free@=-", "a\\=b@=-"}, Options{Stdin: stdin}); err == nil ||
		!strings.Contains(err.Error(), "at most once") {
		t.Fatalf("stdin twice: %v", err)
	}
}

func TestIsItem(t *testing.T) {
	for s, want := range map[string]bool{"a=b": true, "--a=b": false, "=x": true, "issue": false, "-": false, "a:=1": true} {
		if IsItem(s) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
}

func FuzzItems(f *testing.F) {
	tab := loadItemTable(f)
	for _, c := range tab.Cases {
		for _, a := range c.Argv {
			f.Add(a, a)
		}
	}
	schemas := make([]map[string]any, 0, len(tab.Schemas))
	for _, s := range tab.Schemas {
		schemas = append(schemas, s)
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		for _, s := range schemas {
			opt := Options{Stdin: NewOnce(strings.NewReader("x")), ReadFile: func(string) ([]byte, error) {
				return []byte(`{"a":1}`), nil
			}}
			r, err := ParseItems(s, []string{a, b}, opt)
			if err != nil {
				var ue *UsageError
				if !errors.As(err, &ue) {
					t.Fatalf("not a usage error: %v", err)
				}
				continue
			}
			if _, err := json.Marshal(r.Values); err != nil {
				t.Fatalf("unencodable input: %v", err)
			}
		}
	})
}

// `key:=null` on a nullable array is the array's null; on an array of nullable items it is one null element.
func TestJSONNullOnArrays(t *testing.T) {
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"labels": map[string]any{"type": []any{"array", "null"}, "items": map[string]any{"type": "string"}},
		"slots":  map[string]any{"type": "array", "items": map[string]any{"type": []any{"string", "null"}}},
	}}
	out, err := ParseItems(schema, []string{"labels:=null", "slots:=null", "slots=a"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"labels": nil, "slots": []any{nil, "a"}}
	if !reflect.DeepEqual(out.Values, want) {
		t.Fatalf("got %#v, want %#v", out.Values, want)
	}
	if _, err := ParseItems(schema, []string{"labels:=null", "labels=a"}, Options{}); err == nil {
		t.Fatal("a null array and an element: want a usage error")
	}
}

// A list of staged files (kit.FilesField): each files@=path stages one more file, in order.
func TestStageItemsAppendToAList(t *testing.T) {
	ref := map[string]any{"type": "object", "properties": map[string]any{"stage": map[string]any{"type": "string"}}}
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"files": map[string]any{"type": "array", "items": ref, "x-kelso": []any{"stage"}},
		"file":  map[string]any{"type": "object", "properties": ref["properties"], "x-kelso": []any{"stage"}},
	}}
	n := 0
	opt := Options{Stage: func(key, path string) (map[string]any, error) {
		n++
		return map[string]any{"stage": path}, nil
	}}
	out, err := ParseItems(schema, []string{"files@=a.png", "files@=b.png"}, opt)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"files": []any{map[string]any{"stage": "a.png"}, map[string]any{"stage": "b.png"}}}
	if !reflect.DeepEqual(out.Values, want) || n != 2 {
		t.Fatalf("got %#v", out.Values)
	}
	if _, err := ParseItems(schema, []string{"file@=a", "file@=b"}, opt); err == nil {
		t.Fatal("one file given twice: want a usage error")
	}
}
