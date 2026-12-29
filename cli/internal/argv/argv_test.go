package argv

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

var globals = []Flag{{Name: "json", Kind: Bool}, {Name: "fields", Kind: List}, {Name: "dry-run", Kind: Bool}}

var spec = Spec{
	Input: true,
	Args:  []Arg{{Name: "id"}, {Name: "action"}},
	Flags: []Flag{
		{Name: "remind-at", Kind: String},
		{Name: "note", Kind: String},
		{Name: "on", Kind: Bool},
		{Name: "date", Kind: String},
		{Name: "delta", Kind: Int},
		{Name: "ratio", Kind: Number},
		{Name: "add", Kind: List},
		{Name: "ids", Kind: IntList},
		{Name: "agent", Kind: JSON},
		{Name: "due", Kind: String, Nullable: true},
		{Name: "preset", Kind: String, Values: []string{"evening", "tomorrow"}},
		{Name: "connection", Short: "c", Kind: String},
	},
}

func parse(t *testing.T, args ...string) *Result {
	t.Helper()
	r, err := Parse(spec, globals, args, strings.NewReader(`{"title":"from stdin"}`))
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return r
}

func TestPositionalsAndValues(t *testing.T) {
	r := parse(t, "abc", "later", "--remind-at", "2026-12-01T10:00", "--note=ждёт")
	want := map[string]any{"remind_at": "2026-12-01T10:00", "note": "ждёт"}
	if !reflect.DeepEqual(r.Values, want) || r.Args["id"] != "abc" || r.Args["action"] != "later" {
		t.Fatalf("%+v", r)
	}
}

func TestBooleansNeverEatTheNextWord(t *testing.T) {
	r := parse(t, "--on", "abc")
	if r.Values["on"] != true || r.Args["id"] != "abc" {
		t.Fatalf("%+v", r)
	}
	r = parse(t, "abc", "--no-on", "--date", "2026-12-01")
	if r.Values["on"] != false || r.Values["date"] != "2026-12-01" {
		t.Fatalf("%+v", r)
	}
	if r = parse(t, "--on=false"); r.Values["on"] != false {
		t.Fatalf("%+v", r)
	}
}

func TestNumbersListsJSONNull(t *testing.T) {
	r := parse(t, "--delta", "-1", "--ratio", "0.5", "--add", "a,b", "--add", "c", "--ids", "1,2", "--ids=3",
		"--agent", `{"env":"local"}`, "--due", "null", "-c", "gh")
	want := map[string]any{
		"delta": int64(-1), "ratio": 0.5, "add": []string{"a", "b", "c"}, "ids": []int64{1, 2, 3},
		"agent": map[string]any{"env": "local"}, "due": nil, "connection": "gh",
	}
	if !reflect.DeepEqual(r.Values, want) {
		t.Fatalf("got %#v", r.Values)
	}
}

func TestNegativeNumberIsAPositional(t *testing.T) {
	if r := parse(t, "-5"); r.Args["id"] != "-5" {
		t.Fatalf("%+v", r)
	}
}

func TestInputUnderFlags(t *testing.T) {
	r := parse(t, "--input", `{"note":"a","date":"X"}`, "--date", "Y")
	if r.Values["note"] != "a" || r.Values["date"] != "Y" || r.Set["note"] {
		t.Fatalf("%+v", r)
	}
	if r = parse(t, "--input", "-"); r.Values["title"] != "from stdin" {
		t.Fatalf("%+v", r)
	}
}

func TestGlobalsAnywhere(t *testing.T) {
	r := parse(t, "--json", "abc", "--fields", "id,title", "--dry-run")
	if r.Values["json"] != true || r.Values["dry_run"] != true || !reflect.DeepEqual(r.Values["fields"], []string{"id", "title"}) {
		t.Fatalf("%+v", r)
	}
}

func TestUsageErrors(t *testing.T) {
	for name, args := range map[string][]string{
		"unknown flag":       {"--frobnicate", "x"},
		"missing value":      {"--note"},
		"stray argument":     {"a", "b", "c"},
		"bad int":            {"--delta", "ten"},
		"bad number":         {"--ratio", "x"},
		"negated non-bool":   {"--no-note"},
		"enum":               {"--preset", "someday"},
		"bad JSON":           {"--agent", "{"},
		"input not object":   {"--input", "[1]"},
		"input two values":   {"--input", "{} {}"},
		"bool with garbage":  {"--on=maybe"},
		"single dash long":   {"-note", "x"},
		"input missing file": {"--input", "@/nonexistent/x.json"},
	} {
		_, err := Parse(spec, globals, args, nil)
		var ue *UsageError
		if !errors.As(err, &ue) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestUnknownFlagNeverEchoesAValue(t *testing.T) {
	secret := "--ghp_KELSOCANARYaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	_, err := Parse(spec, globals, []string{secret}, nil)
	if err == nil || strings.Contains(err.Error(), "KELSOCANARY") {
		t.Fatalf("err = %v", err)
	}
	_, err = Parse(spec, globals, []string{"--x=KELSOCANARY"}, nil)
	if err == nil || strings.Contains(err.Error(), "KELSOCANARY") {
		t.Fatalf("err = %v", err)
	}
}

func TestRequired(t *testing.T) {
	s := Spec{Flags: []Flag{{Name: "label", Kind: String, Required: true}}, Input: true}
	if _, err := Parse(s, nil, nil, nil); err == nil {
		t.Fatal("missing required flag accepted")
	}
	if _, err := Parse(s, nil, []string{"--input", `{"label":"x"}`}, nil); err != nil {
		t.Fatalf("required satisfied by --input: %v", err)
	}
}

func TestKebab(t *testing.T) {
	for in, want := range map[string]string{"remind_at": "remind-at", "remindAt": "remind-at", "id": "id", "per_page": "per-page"} {
		if got := Kebab(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add("abc --note x --on --add a,b --input {}")
	f.Add("--due null -- --x")
	f.Fuzz(func(t *testing.T, line string) {
		_, _ = Parse(spec, globals, strings.Fields(line), strings.NewReader("{}"))
	})
}

// An Each flag keeps one value per use, commas and spaces included; a List flag splits at commas.
func TestEachFlagIsNeverSplit(t *testing.T) {
	spec := Spec{Flags: []Flag{{Name: "var", Kind: Each}, {Name: "tag", Kind: List}}}
	r, err := Parse(spec, nil, []string{"--var", "ids=[1,2]", "--var=s= a, b", "--tag", "x,y"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v := r.Values["var"].([]string); len(v) != 2 || v[0] != "ids=[1,2]" || v[1] != "s= a, b" {
		t.Fatalf("var %q", v)
	}
	if v := r.Values["tag"].([]string); len(v) != 2 {
		t.Fatalf("tag %q", v)
	}
}

// A list given empty is the empty list, so a setting it names is cleared rather than left as it was; a list value
// that looks like a flag is refused rather than taken as the list (--amr-any --no-browser).
func TestEmptyListAndFlagLikeValue(t *testing.T) {
	r := parse(t, "--add", "")
	if v, ok := r.Values["add"].([]string); !ok || v == nil || len(v) != 0 || !r.Set["add"] {
		t.Fatalf("an empty list: %#v", r.Values["add"])
	}
	if r = parse(t, "--add="); r.Values["add"] == nil {
		t.Fatalf("--add=: %#v", r.Values)
	}
	for _, args := range [][]string{{"--add", "--on"}, {"--add=--on"}, {"--fields", "--json"}} {
		if _, err := Parse(spec, globals, args, strings.NewReader("")); err == nil || !strings.Contains(err.Error(), "looks like a flag") {
			t.Fatalf("%v: %v", args, err)
		}
	}
}
