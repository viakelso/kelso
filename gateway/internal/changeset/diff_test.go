package changeset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"
)

func render(ls []Line) (before, after string) {
	var b, a []string
	for _, l := range ls {
		if l.Op != "+" {
			b = append(b, l.Text)
		}
		if l.Op != "-" {
			a = append(a, l.Text)
		}
	}
	return strings.Join(b, "\n"), strings.Join(a, "\n")
}

// lineDiff is LineDiff without a deadline, failing the test on an error.
func lineDiff(t interface {
	Helper()
	Fatal(...any)
}, before, after string) []Line {
	t.Helper()
	d, err := LineDiff(context.Background(), before, after)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestLineDiff(t *testing.T) {
	got := lineDiff(t, "a\nb\nc\n", "a\nx\nc\n")
	want := []Line{{" ", "a"}, {"-", "b"}, {"+", "x"}, {" ", "c"}}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v", got)
		}
	}
	if d := lineDiff(t, "", "a\n"); len(d) != 1 || d[0] != (Line{"+", "a"}) {
		t.Fatalf("from empty: %v", d)
	}
}

// TestLineDiffProperty: the script rebuilds both sides, and keeps every line the two share in order.
func TestLineDiffProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		gen := rapid.SliceOfN(rapid.SampledFrom([]string{"a", "b", "c", "d"}), 0, 12)
		a, b := strings.Join(gen.Draw(t, "a"), "\n"), strings.Join(gen.Draw(t, "b"), "\n")
		gb, ga := render(lineDiff(t, a, b))
		if gb != a || ga != b {
			t.Fatalf("rebuilt %q→%q, want %q→%q", gb, ga, a, b)
		}
	})
}

// edits is the number of removed and added lines of a script.
func edits(ls []Line) int {
	n := 0
	for _, l := range ls {
		if l.Op != " " {
			n++
		}
	}
	return n
}

// minEdits is the fewest removed and added lines from a to b, by the textbook LCS table (quadratic: small inputs).
func minEdits(a, b []string) int {
	t := make([][]int, len(a)+1)
	for i := range t {
		t[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				t[i][j] = t[i+1][j+1] + 1
			} else {
				t[i][j] = max(t[i+1][j], t[i][j+1])
			}
		}
	}
	return len(a) + len(b) - 2*t[0][0]
}

// TestLineDiffMinimal: the script is a shortest one, as the quadratic LCS says, including lines only one side has.
func TestLineDiffMinimal(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		gen := rapid.SliceOfN(rapid.SampledFrom([]string{"a", "b", "c", "d", "e", "f"}), 0, 40)
		a, b := gen.Draw(t, "a"), gen.Draw(t, "b")
		got := lineDiff(t, strings.Join(a, "\n"), strings.Join(b, "\n"))
		if gb, ga := render(got); gb != strings.Join(a, "\n") || ga != strings.Join(b, "\n") {
			t.Fatalf("rebuilt %q→%q", gb, ga)
		}
		if e, want := edits(got), minEdits(a, b); e != want {
			t.Fatalf("%d edits, the shortest script has %d: %q → %q", e, want, a, b)
		}
	})
}

// A large document diffed against a very different one stays within O(N+M) memory: about 2 MiB of lines a side,
// tens of thousands of edits, with lines moved, changed, and on one side only. The quadratic trace of the plain
// algorithm would take gigabytes here.
func TestLineDiffLargeStaysLinear(t *testing.T) {
	if testing.Short() {
		t.Skip("large input")
	}
	const n = 60_000
	a := make([]string, n)
	for i := range a {
		a[i] = fmt.Sprintf(`      "rule-%05d": "allow"`, i)
	}
	b := make([]string, 0, n)
	for i, l := range a {
		switch {
		case i%3 == 1: // changed
			b = append(b, fmt.Sprintf(`      "rule-%05d": "deny"`, i))
		case i%7 == 0: // dropped
		default:
			b = append(b, l)
		}
	}
	// A block moved to the front, and its order reversed: lines both sides have, far apart.
	moved := slices.Clone(b[len(b)-3000:])
	slices.Reverse(moved)
	b = append(moved, b[:len(b)-3000]...)
	before, after := strings.Join(a, "\n"), strings.Join(b, "\n")
	if len(before) < 1<<20 {
		t.Fatalf("the document is %d bytes", len(before))
	}
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	start := time.Now()
	got := lineDiff(t, before, after)
	took := time.Since(start)
	runtime.ReadMemStats(&m1)
	if gb, ga := render(got); gb != before || ga != after {
		t.Fatal("the script doesn't rebuild the two sides")
	}
	if e := edits(got); e < 40_000 {
		t.Fatalf("only %d edits", e)
	}
	// Everything LineDiff allocated in all, the output included: a few times the input, never its square.
	if alloc := m1.TotalAlloc - m0.TotalAlloc; alloc > 256<<20 {
		t.Fatalf("allocated %d MiB", alloc>>20)
	}
	if took > time.Minute {
		t.Fatalf("took %s", took)
	}
	t.Logf("%d lines a side, %d edits: %s, %d MiB allocated", n, edits(got), took, (m1.TotalAlloc-m0.TotalAlloc)>>20)
}

// permuted is n lines and the same n lines in another order (every line on both sides, far apart): the most work a
// diff of their size can take. Every tenth line of after is new, so each side also has lines the other lacks.
func permuted(n int) (before, after string) {
	a, b := make([]string, n), make([]string, n)
	for i := range a {
		a[i] = fmt.Sprintf(`  "line-%06d": true`, i)
		b[i] = fmt.Sprintf(`  "line-%06d": true`, (i*7919)%n)
		if i%10 == 0 {
			b[i] = fmt.Sprintf(`  "new-%06d": true`, i)
		}
	}
	return strings.Join(a, "\n"), strings.Join(b, "\n")
}

// Above the bound a bisection settles for the point it reached furthest: the script still rebuilds both sides and marks
// every line only one side has, and the same input always gives the same script (the digest and the recheck at
// apply depend on it).
func TestLineDiffAboveTheBound(t *testing.T) {
	before, after := permuted(12_000)
	if lines := 2 * 12_000; Bound(lines) >= lines/2 {
		t.Fatalf("the input is under the bound %d", Bound(lines))
	}
	got := lineDiff(t, before, after)
	if gb, ga := render(got); gb != before || ga != after {
		t.Fatal("the script doesn't rebuild the two sides")
	}
	inA, inB := map[string]bool{}, map[string]bool{}
	for _, l := range strings.Split(before, "\n") {
		inA[l] = true
	}
	for _, l := range strings.Split(after, "\n") {
		inB[l] = true
	}
	for _, l := range got {
		if (l.Op == " " && (!inA[l.Text] || !inB[l.Text])) || (l.Op == "-" && !inA[l.Text]) || (l.Op == "+" && !inB[l.Text]) {
			t.Fatalf("%q %q is wrong", l.Op, l.Text)
		}
		if (l.Op != "-" && !inB[l.Text]) || (l.Op != "+" && !inA[l.Text]) {
			t.Fatalf("%q %q: a line one side lacks isn't marked", l.Op, l.Text)
		}
	}
	if again := lineDiff(t, before, after); !slices.Equal(got, again) {
		t.Fatal("the same input gave another script")
	}
}

// The worst input the bound is for, 100k lines a side all moved, is diffed in about a second, not minutes.
func TestLineDiffWorstCaseTime(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("a wall-clock bound: not under -short or the race detector")
	}
	before, after := permuted(100_000)
	start := time.Now()
	got := lineDiff(t, before, after)
	took := time.Since(start)
	if gb, ga := render(got); gb != before || ga != after {
		t.Fatal("the script doesn't rebuild the two sides")
	}
	if took > 3*time.Second {
		t.Fatalf("took %s", took)
	}
	t.Logf("100k lines a side, %d edits: %s", edits(got), took)
}

// A request that ends stops the diff: LineDiff returns the context's error instead of a script.
func TestLineDiffStopsWithItsContext(t *testing.T) {
	before, after := permuted(100_000)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if d, err := LineDiff(ctx, before, after); !errors.Is(err, context.Canceled) || d != nil {
		t.Fatalf("got %d lines, %v", len(d), err)
	}
	if took := time.Since(start); took > time.Second && !raceEnabled {
		t.Fatalf("stopped after %s", took)
	}
}

// PolicyText writes a document read back from jsonb (keys by length, its own spacing) and the same document encoded
// from a struct the same way; it keeps numbers as written; it escapes invisible format characters, which no line
// shows raw.
func TestPolicyText(t *testing.T) {
	stored := json.RawMessage(`{"rules": [{"id": "r", "outcome": "allow"}], "version": 1, "connections": {"gh": {"shortcut": "read-only"}}}`)
	encoded := json.RawMessage(`{"version":1,"connections":{"gh":{"shortcut":"read-only"}},"rules":[{"outcome":"allow","id":"r"}]}`)
	a, err := PolicyText(stored)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := PolicyText(encoded); err != nil || a != b {
		t.Fatalf("stored:\n%s\nencoded:\n%s\n%v", a, b, err)
	}
	if !strings.Contains(a, `  "version": 1`+"\n") || strings.Contains(a, ",\n") {
		t.Fatalf("text:\n%s", a)
	}
	if got, err := PolicyText(json.RawMessage(`{"n": 12345678901234567890, "f": 1.50}`)); err != nil || !strings.Contains(got, "12345678901234567890") || !strings.Contains(got, "1.50") {
		t.Fatalf("numbers: %s %v", got, err)
	}
	spoof := json.RawMessage(`{"id": "allow\u202e\u2066wolla", "zw": "a\u200bb", "emoji": "\ud83d\ude00", "back": "\\u202e"}`)
	got, err := PolicyText(spoof)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsFunc(got, isFormat) || !strings.Contains(got, `"allow\u202e\u2066wolla"`) || !strings.Contains(got, `"a\u200bb"`) ||
		!strings.Contains(got, "😀") || !strings.Contains(got, `"\\u202e"`) {
		t.Fatalf("escaped:\n%s", got)
	}
	if got, err := PolicyText(nil); err != nil || got != "" {
		t.Fatalf("no document: %q %v", got, err)
	}
}

func TestDescribe(t *testing.T) {
	f := func(m map[string]string) map[string]json.RawMessage {
		out := map[string]json.RawMessage{}
		for k, v := range m {
			b, _ := json.Marshal(v)
			out[k] = b
		}
		return out
	}
	for _, c := range []struct {
		route  string
		params map[string]string
		fields map[string]string
		want   string
	}{
		{"POST /v1/admin/connections", nil, map[string]string{"label": "gh", "connector": "github", "scope": "shared", "shortcut": "approve-writes"},
			"Create connection gh (github, shared, shortcut approve-writes)"},
		{"POST /v1/admin/connections", nil, map[string]string{"label": "gh", "connector": "github"}, "Create connection gh (github)"},
		{"POST /v1/admin/connections", nil, map[string]string{"label": "gh"}, "Create connection gh"},
		{"POST /v1/admin/policies/{version}/activate", map[string]string{"version": "4"}, nil, "Activate policy version 4"},
		{"GET /nowhere", nil, nil, "GET /nowhere"},
		// A value the proposer chose is quoted when it could read as the gateway's words, and never runs long.
		{"POST /v1/admin/connections", nil, map[string]string{"label": "gh; doesn't widen anything", "connector": "github"},
			`Create connection "gh; doesn't widen anything" (github)`},
		{"POST /v1/admin/connections/{connection}/disable", map[string]string{"connection": "a,b)"}, nil,
			`Disable connection "a,b)"`},
		{"POST /v1/watches", nil, map[string]string{"connection": "gh", "kind": strings.Repeat("x", 100)},
			`Create a watch (on gh, "` + strings.Repeat("x", 63) + `…")`},
	} {
		if got := Describe(c.route, c.params, f(c.fields)); got != c.want {
			t.Errorf("%s %v: %q, want %q", c.route, c.fields, got, c.want)
		}
	}
}
