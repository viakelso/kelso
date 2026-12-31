package policy

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"viakelso.com/kelso/gateway/internal/core"
)

func TestGlob(t *testing.T) {
	tests := []struct {
		kind    globKind
		pattern string
		in      string
		want    bool
	}{
		{globID, "github.issue.*", "github.issue.comment.create", true},
		{globID, "github.*", "github.issue.get", true},
		{globID, "github.*", "gitlab.issue.get", false},
		{globID, "*.delete", "github.repo.delete", true},
		{globID, "*.delete", "github.repo.delete2", false},
		{globID, "github.issue.get", "github.issue.get", true},
		{globID, "github.issue.get", "github.issue.gets", false},
		{globID, "a*b*c", "aXXbYYc", true},
		{globID, "a*b*c", "aXXbYY", false},
		{globID, "*", "", true},
		{globPath, "/repos/*/issues", "/repos/acme/issues", true},
		{globPath, "/repos/*/issues", "/repos/a/b/issues", false},
		{globPath, "/repos/**", "/repos/a/b/issues", true},
		{globPath, "/repos/**/issues", "/repos/a/b/issues", true},
		{globPath, "/repos/*", "/repos/", true},
		{globPath, "/user", "/user/", false},
	}
	for _, tc := range tests {
		g, err := compileGlob(tc.pattern, tc.kind)
		if err != nil {
			t.Fatal(err)
		}
		if got := g.match(tc.in); got != tc.want {
			t.Errorf("%q ~ %q (kind %d): got %v", tc.pattern, tc.in, tc.kind, got)
		}
	}
	for _, bad := range []string{"", "a***", strings.Repeat("a", maxPattern+1), "a\x00"} {
		if _, err := compileGlob(bad, globID); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// No exponential backtracking: a hostile pattern against a long input finishes at once.
	g, _ := compileGlob(strings.Repeat("*a", 100)+"b", globID)
	if g.match(strings.Repeat("a", maxGlobInput)) {
		t.Fatal("matched without b")
	}
}

// globRef is the reference semantics as a regular expression (RE2: linear time).
func globRef(pattern string, kind globKind) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if c != '*' {
			b.WriteString(regexp.QuoteMeta(string(c)))
			continue
		}
		double := i+1 < len(pattern) && pattern[i+1] == '*'
		if double {
			i++
		}
		if kind == globID || double {
			b.WriteString("(?s:.*)")
		} else {
			b.WriteString("[^/]*")
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

func FuzzGlob(f *testing.F) {
	f.Add("github.*", "github.issue.get", false)
	f.Add("/repos/*/x/**", "/repos/a/x/b/c", true)
	f.Add("*a*b", "zzazzb", false)
	f.Fuzz(func(t *testing.T, pattern, in string, path bool) {
		kind := globID
		if path {
			kind = globPath
		}
		g, err := compileGlob(pattern, kind)
		// The regexp reference reads invalid UTF-8 as U+FFFD; compare on valid text only.
		if err != nil || len(in) > maxGlobInput || !utf8.ValidString(in) {
			return
		}
		// Adjacent stars of mixed widths collapse to the widest one, in both implementations.
		ref := globRef(collapseStars(pattern), kind)
		if got, want := g.match(in), ref.MatchString(in); got != want {
			t.Fatalf("%q ~ %q: got %v want %v", pattern, in, got, want)
		}
	})
}

// collapseStars rewrites runs of '*' to "**" when any star in the run crosses separators, else to "*".
func collapseStars(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); {
		if p[i] != '*' {
			b.WriteByte(p[i])
			i++
			continue
		}
		j := i
		for j < len(p) && p[j] == '*' {
			j++
		}
		if j-i >= 2 {
			b.WriteString("**")
		} else {
			b.WriteString("*")
		}
		i = j
	}
	return b.String()
}

func FuzzParseDocument(f *testing.F) {
	f.Add([]byte(designExample))
	f.Add([]byte("version: 1\nconnections: {c: {shortcut: read-only, top_direct: [a.b]}}"))
	f.Add([]byte(`{"version":1,"rules":[{"id":"a","match":{"args":{"n":{"lt":1}}},"outcome":"allow","when":"has(args.n) && args.n < 2"}]}`))
	f.Add([]byte("version: 1\nrules: [{id: a, match: {targets: {repo: [x]}}, when: 'matchesTarget(\"repo\", [\"x\"])', outcome: deny}]"))
	f.Fuzz(func(t *testing.T, src []byte) {
		doc, err := documentNamed(src)
		if err != nil {
			var pe *ParseError
			if !asParseError(err, &pe) {
				t.Fatalf("not a ParseError: %T %v", err, err)
			}
			return
		}
		// A document that parses has a canonical form that parses to the same hash.
		c, err := doc.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		back, err := documentNamed(c)
		if err != nil {
			t.Fatalf("canonical form does not parse: %v\n%s", err, c)
		}
		h1, _ := doc.Hash()
		h2, _ := back.Hash()
		if h1 != h2 {
			t.Fatalf("hash changed on round trip\n%s", c)
		}
		// And it decides any descriptor without panicking.
		p, err := Compile(doc)
		if err != nil {
			t.Fatal(err)
		}
		_ = Evaluate(p, desc(write, targets("repo", "x"), args("n", 1)), core.DecisionContext{})
	})
}

func asParseError(err error, pe **ParseError) bool {
	p, ok := err.(*ParseError) //nolint:errorlint // ParseDocument returns it unwrapped
	*pe = p
	return ok
}

// Evaluate never panics on a hostile descriptor (all of it comes from the request and the catalog).
func FuzzEvaluate(f *testing.F) {
	d, _ := json.Marshal(desc(write, targets("repo", "a"), args("n", 1)))
	f.Add(d)
	f.Add([]byte(`{"tier":"http","http":{"method":"POST","path":"/x"},"session":{"taint":"base"}}`))
	f.Add([]byte(`{"tier":"mcp","mcp":{"class":""},"action":"release"}`))
	p := mustPolicy(f, strings.Replace(designExample, "\nmasking:", `
  - { id: t, match: { targets: { repo: [a] }, args: { n: { gt: 0 } } }, when: 'matchesTarget("repo", ["a"]) && has(args.n)', outcome: ask }
masking:`, 1))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var d core.Descriptor
		if json.Unmarshal(raw, &d) != nil {
			return
		}
		x := Evaluate(p, d, core.DecisionContext{})
		if x.Decision.Outcome == "" {
			t.Fatal("no outcome")
		}
	})
}

func FuzzFixtures(f *testing.F) {
	f.Add([]byte("- name: a\n  descriptor: {tier: op, op: {id: x, kind: read, risk: 1}}\n  expect: allow\n"))
	p := mustPolicy(f, "version: 1\n")
	f.Fuzz(func(t *testing.T, src []byte) {
		_, _ = RunFixtures(p, src, testConnections)
	})
}
