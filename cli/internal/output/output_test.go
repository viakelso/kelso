package output

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestPickFields(t *testing.T) {
	obj := map[string]any{"a": 1, "b": map[string]any{"c": 2, "d": 3}}
	if got := PickFields(obj, []string{"b.c"}); !reflect.DeepEqual(got, map[string]any{"b": map[string]any{"c": 2}}) {
		t.Fatalf("%v", got)
	}
	arr := []any{map[string]any{"a": 1, "b": 2}, map[string]any{"a": 3}}
	if got := PickFields(arr, []string{"a"}); !reflect.DeepEqual(got, []any{map[string]any{"a": 1}, map[string]any{"a": 3}}) {
		t.Fatalf("%v", got)
	}
	if got := PickFields(map[string]any{"a": 1}, []string{"missing"}); !reflect.DeepEqual(got, map[string]any{}) {
		t.Fatalf("%v", got)
	}
}

func TestModeFor(t *testing.T) {
	none := func(string) string { return "" }
	envJSON := func(k string) string {
		if k == "KELSO_OUTPUT" {
			return "json"
		}
		return ""
	}
	if ModeFor(false, none, false) != JSON || ModeFor(false, none, true) != Table || ModeFor(true, none, true) != JSON || ModeFor(false, envJSON, true) != JSON {
		t.Fatal("mode")
	}
}

func TestCleanStripsEscapes(t *testing.T) {
	for in, want := range map[string]string{
		"ok\x1b[2J\x1b]0;pwned\x07 \x1b[31mred\x1b[0m\x07": "ok red",
		"a\x1bPdcs\x1b\\b":       "ab",
		"evil\x1b[2Jtitle\nnext": "eviltitle next",
		"rtl\u202eevil\u200b":    "rtlevil",
		"c1\u009b31mx":           "c1x",
		"bad\xffutf8":            "bad�utf8",
		"\x1b":                   "",
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTableHasNoEscapes(t *testing.T) {
	var b bytes.Buffer
	rows := []map[string]any{{"id": "apr_1", "summary": "Merge\x1b[2J PR\nnow"}, {"id": "apr_2", "summary": "x"}}
	if err := Write(&b, Table, rows, []Column{{Header: "ID", Path: "id"}, {Header: "SUMMARY", Path: "summary"}}, nil); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if strings.ContainsRune(out, 0x1b) || !strings.HasPrefix(out, "ID     SUMMARY\n") || !strings.Contains(out, "Merge PR now") {
		t.Fatalf("%q", out)
	}
}

func TestJSONEscapesControlCharacters(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, JSON, map[string]any{"s": "a\x1b[2Jb"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(b.String(), 0x1b) || !strings.Contains(b.String(), `\u001b`) {
		t.Fatalf("%q", b.String())
	}
}

func FuzzClean(f *testing.F) {
	f.Add("ok\x1b[2J\x1b]0;x\x07\u202e")
	f.Fuzz(func(t *testing.T, s string) {
		c := Clean(s)
		if !utf8.ValidString(c) {
			t.Fatal("invalid UTF-8")
		}
		for _, r := range c {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x202e || r == 0x200b {
				t.Fatalf("control %U survived in %q", r, c)
			}
		}
	})
}

// TestJSONEscapesTerminalControls: JSON writes C1 controls and format characters (bidi overrides, zero-width, tags
// beyond the BMP) as escapes, so a terminal never acts on them, and reads back as the same value.
func TestJSONEscapesTerminalControls(t *testing.T) {
	in := map[string]any{"a\u200bb": "x\u007f\u009b2J\u202ey\ufeff\U000e0041 \u00e9 \\ \U0001f600"}
	var b bytes.Buffer
	if err := Write(&b, JSON, in, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, r := range b.String() {
		if r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			t.Errorf("raw %U in %q", r, b.String())
		}
	}
	if !strings.Contains(b.String(), `\u009b2J\u202ey`) || !strings.Contains(b.String(), "\u00e9") {
		t.Errorf("output %q", b.String())
	}
	var out map[string]any
	if err := json.Unmarshal(b.Bytes(), &out); err != nil || !reflect.DeepEqual(out, in) {
		t.Errorf("reads back as %q, %v", out, err)
	}
}
