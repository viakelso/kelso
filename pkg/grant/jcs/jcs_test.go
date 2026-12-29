package jcs

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
)

// u expands %uXXXX to the JSON escape backslash-u-XXXX, so escapes in test inputs stay escapes in the source.
func u(s string) string { return strings.ReplaceAll(s, "%u", "\\"+"u") }

func TestCanonicalize(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		// RFC 8785 §3.2.2 example (sorting, numbers, literals, escaping).
		{`{"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
		   "string": "%u20ac$%u000F%u000aA'%u0042%u0022%u005c\\\"\/",
		   "literals": [null, true, false]}`,
			`{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],` +
				"\"string\":\"\u20ac$%u000f\\nA'B\\\"\\\\\\\\\\\"/\"}"},
		// RFC 8785 §3.2.3 sorting by UTF-16 code units.
		{`{"%u20ac": "Euro Sign", "\r": "Carriage Return", "%ufb33": "Hebrew Letter Dalet With Dagesh",
		   "1": "One", "%ud83d%ude00": "Emoji: Grinning Face", "%u0080": "Control", "%u00f6": "Latin Small Letter O With Diaeresis"}`,
			"{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\"," +
				"\"\u20ac\":\"Euro Sign\",\"\U0001F600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}"},
		{` [ ] `, `[]`},
		{`{}`, `{}`},
		{`{"b":1,"a":{"d":[1,2,{"z":0,"y":-0}],"c":"x"}}`, `{"a":{"c":"x","d":[1,2,{"y":0,"z":0}]},"b":1}`},
		{`"%u00e9"`, "\"\u00e9\""},
		{`"\b\f\n\r\t%u001f"`, `"\b\f\n\r\t%u001f"`},
		{`9007199254740991`, `9007199254740991`},
		{`-9007199254740991`, `-9007199254740991`},
		{`1.0`, `1`},
		{`1e2`, `100`},
		{`0e-400`, `0`},
		{`-0.000e5`, `0`},
		{`5e-324`, `5e-324`},
		{`1e20`, `100000000000000000000`},
		{`100000000000000000000`, `100000000000000000000`},
		{`9007199254740992`, `9007199254740992`},
	} {
		c.in, c.want = u(c.in), u(c.want)
		got, err := Canonicalize([]byte(c.in))
		if err != nil {
			t.Errorf("Canonicalize(%s): %v", c.in, err)
			continue
		}
		if string(got) != c.want {
			t.Errorf("Canonicalize(%s)\n got %s\nwant %s", c.in, got, c.want)
		}
	}
}

func TestRejects(t *testing.T) {
	for name, in := range map[string]string{
		"duplicate key":        `{"a":1,"a":1}`,
		"duplicate via escape": `{"a":1,"%u0061":2}`,
		"lone high surrogate":  `"%ud800"`,
		"lone low surrogate":   `"%udc00"`,
		"high then non-low":    `"%ud800%u0041"`,
		"invalid utf8":         "\"\xff\"",
		"overlong utf8":        "\"\xc0\xaf\"",
		"unsafe integer":       `9007199254740993`,
		"unsafe negative":      `-9007199254740993`,
		"inexact large":        `1152921504606846977`,
		"inexact canonical":    `1152921504606846976`,
		"inexact via exponent": `1.152921504606846976e18`,
		"inexact huge literal": `1000000000000000000000001`,
		"overflow":             `1e400`,
		"underflow":            `1e-400`,
		"underflow mantissa":   `-0.5e-330`,
		"trailing":             `{} {}`,
		"trailing comma":       `[1,]`,
		"leading zero":         `01`,
		"bare dot":             `1.`,
		"plus":                 `+1`,
		"nan":                  `NaN`,
		"single quotes":        `'a'`,
		"control in string":    "\"a\nb\"",
		"bad escape":           `"\x"`,
		"empty":                ``,
		"unterminated":         `{"a":`,
		"comment":              `{} // c`,
		"deep":                 strings.Repeat("[", MaxDepth+2) + strings.Repeat("]", MaxDepth+2),
	} {
		if _, err := Canonicalize([]byte(u(in))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Canonicalize(make([]byte, MaxInput+1)); !errors.Is(err, ErrTooLarge) {
		t.Error("oversized input accepted")
	}
}

func TestErrorDoesNotQuoteInput(t *testing.T) {
	_, err := Canonicalize([]byte(`{"KELSOCANARY_secret":1,"KELSOCANARY_secret":2}`))
	if err == nil || strings.Contains(err.Error(), "KELSOCANARY") {
		t.Fatalf("err = %v", err)
	}
}

func TestFormatNumber(t *testing.T) {
	// From RFC 8785 Appendix B and ECMAScript Number::toString.
	for _, c := range []struct {
		bits uint64
		want string
	}{
		{0x0000000000000000, "0"},
		{0x8000000000000000, "0"},
		{0x0000000000000001, "5e-324"},
		{0x8000000000000001, "-5e-324"},
		{0x7fefffffffffffff, "1.7976931348623157e+308"},
		{0xffefffffffffffff, "-1.7976931348623157e+308"},
		{0x4340000000000000, "9007199254740992"},
		{0xc340000000000000, "-9007199254740992"},
		{0x4430000000000000, "295147905179352830000"},
		{0x44b52d02c7e14af5, "9.999999999999997e+22"},
		{0x44b52d02c7e14af6, "1e+23"},
		{0x44b52d02c7e14af7, "1.0000000000000001e+23"},
		{0x444b1ae4d6e2ef4e, "999999999999999700000"},
		{0x444b1ae4d6e2ef4f, "999999999999999900000"},
		{0x444b1ae4d6e2ef50, "1e+21"},
		{0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"},
		{0x3eb0c6f7a0b5ed8d, "0.000001"},
		{0x41b3de4355555553, "333333333.3333332"},
		{0x41b3de4355555554, "333333333.33333325"},
		{0x41b3de4355555555, "333333333.3333333"},
		{0x41b3de4355555556, "333333333.3333334"},
		{0x41b3de4355555557, "333333333.33333343"},
		{0xbecbf647612f3696, "-0.0000033333333333333333"},
		{0x43143ff3c1cb0959, "1424953923781206.2"},
	} {
		if got := FormatNumber(math.Float64frombits(c.bits)); got != c.want {
			t.Errorf("FormatNumber(%#x) = %s, want %s", c.bits, got, c.want)
		}
	}
}

func FuzzCanonicalize(f *testing.F) {
	for _, s := range []string{`{"a":[1,2.5,-3e10,"xé"],"b":null}`, `"😀"`, `[true,false,{}]`, `1e-7`, `{"":""}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		out, err := Canonicalize(in)
		if err != nil {
			return
		}
		// Idempotent, and valid JSON that encoding/json reads as the same value.
		again, err := Canonicalize(out)
		if err != nil || !bytes.Equal(again, out) {
			t.Fatalf("not idempotent: %q -> %q -> %q (%v)", in, out, again, err)
		}
		var a, b any
		if json.Unmarshal(in, &a) != nil || json.Unmarshal(out, &b) != nil {
			t.Fatalf("canonical form not valid JSON: %q", out)
		}
		if !sameJSON(a, b) {
			t.Fatalf("meaning changed: %q -> %q", in, out)
		}
	})
}

// sameJSON compares decoded JSON values; numbers compare as float64, so -0 equals 0 (RFC 8785 writes -0 as 0).
func sameJSON(a, b any) bool {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, v := range x {
			if w, ok := y[k]; !ok || !sameJSON(v, w) {
				return false
			}
		}
		return true
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !sameJSON(x[i], y[i]) {
				return false
			}
		}
		return true
	case float64:
		y, ok := b.(float64)
		return ok && x == y
	default:
		return a == b
	}
}
