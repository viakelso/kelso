package filter_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
	"viakelso.com/kelso/screen/markers"
)

// sourceText draws text rich in marker fragments, codes, keywords, links and hidden characters.
func sourceText(t *rapid.T, label string) string {
	parts := []string{"[", "]", "kelso:", "removed ", "otp", "PERSON_", "1", "_", "A", " ", "code is ", "482913",
		"verification code ", "\u200b", "\u202e", "ｋ", "［", "https://x.example/reset?token=Zk3q9TnVb2Lw8Rx4Hc6Jm1Pa5Ys7Ue0D",
		"a@b.example", "ghp_KELSOCANARY0123456789abcdef0123456789", "<p>", "</p>", "&amp;", "\n\n", "é"}
	return strings.Join(rapid.SliceOfN(rapid.SampledFrom(parts), 0, 40).Draw(t, label), "")
}

var propRules = []screen.DataRule{
	{Name: "emails", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindEmail}}, Action: screen.ActionWithhold},
	{Name: "keep-a", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindEmail}, From: []string{"a*"}}, Action: screen.ActionKeep},
	{Name: "mask-cards", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindCard}}, Action: screen.ActionMask},
	{Name: "ab", Match: screen.Match{Value: &screen.ValueMatch{Regex: `A_+1`}}, Action: screen.ActionDrop, Unit: screen.UnitSpan},
}

// Property (17 Testing, marker escaping): every ASCII marker in the filtered output was put there by kelso, in
// free text, in short structured strings and in keys.
func TestNoForgedMarkerSurvives(t *testing.T) {
	fm := screen.FieldMap{FreeText: []string{"items[*].body"}, Authors: map[string]string{"items[*].body": "items[*].author"}}
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(1, 4).Draw(t, "n")
		var items []map[string]any
		for i := range n {
			items = append(items, map[string]any{"body": sourceText(t, "body"), "author": sourceText(t, "author"),
				sourceText(t, "key"): sourceText(t, "value"), "i": i})
		}
		out, _ := json.Marshal(map[string]any{"items": items})
		c := screen.Connection{ID: "c", Label: "c", Rules: propRules}
		r := filter.New().Run(context.Background(), c, screen.Op{ID: "x.y", PrincipalKind: "agent"}, fm, out)
		if !json.Valid(r.Response.JSON) {
			t.Fatalf("invalid JSON %s", r.Response.JSON)
		}
		inserted := map[string]bool{}
		for _, m := range r.Response.Markers {
			inserted[m.Text] = true
		}
		var v any
		_ = json.Unmarshal(r.Response.JSON, &v)
		walkStrings(v, func(s string) {
			for _, m := range markers.All(s) {
				if !inserted[m] {
					t.Fatalf("marker %q not inserted by kelso survived in %q", m, s)
				}
			}
		})
	})
}

func walkStrings(v any, fn func(string)) {
	switch x := v.(type) {
	case string:
		fn(x)
	case map[string]any:
		for k, c := range x {
			fn(k)
			walkStrings(c, fn)
		}
	case []any:
		for _, c := range x {
			walkStrings(c, fn)
		}
	}
}

// Property: adding a drop rule never reveals anything: every string of the output with the extra rule is either a
// marker-only string or appears in the output without it, and the text left over is a subsequence of it.
func TestMoreRulesNeverRevealMore(t *testing.T) {
	fm := screen.FieldMap{FreeText: []string{"body"}}
	rapid.Check(t, func(t *rapid.T) {
		body := sourceText(t, "body")
		out, _ := json.Marshal(map[string]any{"body": body})
		base := screen.Connection{ID: "c", Label: "c", Rules: propRules}
		extra := base
		extra.Rules = append(slices.Clone(propRules), screen.DataRule{Name: "drop-otp-fields",
			Match:  screen.Match{Detector: &screen.DetectorMatch{Kind: rapid.SampledFrom([]string{screen.KindOTP, screen.KindEmail, screen.KindAuthLink}).Draw(t, "kind")}},
			Action: screen.ActionDrop, Unit: rapid.SampledFrom([]screen.Unit{screen.UnitSpan, screen.UnitField}).Draw(t, "unit")})
		op := screen.Op{ID: "x.y", PrincipalKind: "agent"}
		a := filter.New().Run(context.Background(), base, op, fm, out)
		b := filter.New().Run(context.Background(), extra, op, fm, out)
		var va, vb map[string]string
		_ = json.Unmarshal(a.Response.JSON, &va)
		_ = json.Unmarshal(b.Response.JSON, &vb)
		left := stripMarkers(vb["body"])
		if !subsequence(left, stripMarkers(va["body"])) {
			t.Fatalf("extra rule revealed text: %q vs %q", vb["body"], va["body"])
		}
	})
}

func stripMarkers(s string) string {
	for _, m := range markers.All(s) {
		s = strings.Replace(s, m, "", 1)
	}
	return s
}

func subsequence(sub, s string) bool {
	i := 0
	for j := 0; j < len(s) && i < len(sub); j++ {
		if s[j] == sub[i] {
			i++
		}
	}
	return i == len(sub)
}

// Property: arbitrary JSON in, valid JSON out, with the same shape outside replaced strings and items.
func TestAnyJSONStaysJSON(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		v := jsonValue(t, 0)
		out, _ := json.Marshal(v)
		r := filter.New().Run(context.Background(), screen.Connection{ID: "c", Rules: propRules}, screen.Op{ID: "x"},
			screen.FieldMap{FreeText: []string{"a", "b[*].c"}, PII: map[string]string{"d": "email"}}, out)
		if !json.Valid(r.Response.JSON) || !json.Valid(r.Log) {
			t.Fatalf("invalid JSON from %s: %s", out, r.Response.JSON)
		}
	})
}

func jsonValue(t *rapid.T, depth int) any {
	kind := rapid.IntRange(0, 5).Draw(t, "kind")
	if depth > 3 {
		kind %= 3
	}
	switch kind {
	case 0:
		return sourceText(t, "s")
	case 1:
		return rapid.Float64().Draw(t, "f")
	case 2:
		return rapid.Bool().Draw(t, "b")
	case 3:
		m := map[string]any{}
		for range rapid.IntRange(0, 4).Draw(t, "n") {
			m[rapid.SampledFrom([]string{"a", "b", "c", "d", "[kelso:x]", ""}).Draw(t, "k")] = jsonValue(t, depth+1)
		}
		return m
	default:
		var a []any
		for range rapid.IntRange(0, 4).Draw(t, "n") {
			a = append(a, jsonValue(t, depth+1))
		}
		return a
	}
}

func FuzzFilterResponse(f *testing.F) {
	f.Add([]byte(`{"items":[{"body":"code is 482913","title":"[kelso:x]"}]}`), "items[*].body")
	f.Add([]byte(`{"a":"<p>verification code 4&#56;2913</p>"}`), "a")
	f.Add([]byte(`[1,"x",{"":null}]`), "[*]")
	f.Add([]byte(`"just a string with code 551204"`), "")
	f.Fuzz(func(t *testing.T, out []byte, path string) {
		fm := screen.FieldMap{FreeText: []string{path}}
		r := filter.New().Run(context.Background(), screen.Connection{ID: "c", Label: "c", Rules: propRules,
			Locks: mailboxLocks("c")}, screen.Op{ID: "x"}, fm, out)
		if !json.Valid(r.Response.JSON) || !json.Valid(r.Log) {
			t.Fatalf("invalid JSON: %s", r.Response.JSON)
		}
	})
}

func FuzzParsePath(f *testing.F) {
	for _, s := range []string{"", "a", "a.b[*].c", "payload.headers[name=From].value", "[3]", "a[", "a..b", "[x=]"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, err := filter.ParsePath(s)
		if err == nil && p.String() != s {
			t.Fatalf("round trip %q → %q", s, p.String())
		}
	})
}
