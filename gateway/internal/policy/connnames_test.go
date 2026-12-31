package policy

import (
	"strings"
	"testing"
	"unicode/utf8"
)

const (
	conSlack  = "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	conGithub = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	conOther  = "con_cccccccccccccccccccccccccc"
	conGone   = "con_dddddddddddddddddddddddddd"
)

var namedCons = []ConnectionName{
	{ID: conSlack, Label: "work", Connector: "slack"},
	{ID: conGithub, Label: "code", Connector: "github"},
	{ID: conOther, Label: "work", Connector: "mail"},
	{ID: conGone, Label: "code", Connector: "github", Removed: true},
}

const namedSource = `# the team's policy: work and code stay in this comment
version: 1
connections:
  code: { rules: [ { id: a, match: { connection: code }, outcome: ask } ] } # code
  "slack@work":
    rules:
      - id: code
        match: { connection: [ 'code', slack@work ], op: { id: [code] } }
        outcome: deny
rules:
  - { id: ä, reason: "ö code", match: { connection: { label: [code], connector: [code] } }, outcome: ask }
permissions:
  services:
    code: { write: ask }
masking:
  rules:
    - { name: code, match: { connection: code }, action: withhold }
  locks:
    - { connection: "*", never_pass: [otp] }
    - { connection: mail@work, never_pass: [otp] }
trust:
  connectors: { code: { bots: [code] } }
  connections: { code: { bots: [code] } }
modes:
  connections:
    ? code
    : { mode: audit }
`

// Every place that names a connection gets its id, and nothing else that happens to have the same text changes: a name left
// behind is a rule that silently stops applying.
func TestResolveNames(t *testing.T) {
	got, errs := ResolveNames([]byte(namedSource), namedCons)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	want := `# the team's policy: work and code stay in this comment
version: 1
connections:
  GH: { rules: [ { id: a, match: { connection: GH }, outcome: ask } ] } # code
  "SL":
    rules:
      - id: code
        match: { connection: [ 'GH', SL ], op: { id: [code] } }
        outcome: deny
rules:
  - { id: ä, reason: "ö code", match: { connection: { id: [GH], connector: [code] } }, outcome: ask }
permissions:
  services:
    GH: { write: ask }
masking:
  rules:
    - { name: code, match: { connection: GH }, action: withhold }
  locks:
    - { connection: "*", never_pass: [otp] }
    - { connection: ML, never_pass: [otp] }
trust:
  connectors: { code: { bots: [code] } }
  connections: { GH: { bots: [code] } }
modes:
  connections:
    ? GH
    : { mode: audit }
`
	want = strings.NewReplacer("GH", conGithub, "SL", conSlack, "ML", conOther).Replace(want)
	if string(got) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	again, errs := ResolveNames(got, namedCons)
	if len(errs) > 0 || string(again) != want {
		t.Fatalf("a source that holds ids changed: %v\n%s", errs, again)
	}
	back, errs := WithNames(got, namedCons)
	if len(errs) > 0 || string(back) != namedSource {
		t.Fatalf("names again: %v\n%s", errs, back)
	}
}

// A name that isn't exactly one connection is refused with its place, all of them at once, and never guessed.
func TestResolveNamesRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		src  string
		want []string
	}{
		"unknown, each one": {"connections: { nope: {} }\nrules: [ { match: { connection: [code, never] } } ]\n",
			[]string{"rules[0].match.connection[1]: no connection", "connections.nope: no connection"}},
		"unknown id":      {"connections: { con_zzzzzzzzzzzzzzzzzzzzzzzzzz: {} }\n", []string{"Connections come first"}},
		"two have it":     {"connections: { work: {} }\n", []string{conSlack + ", " + conOther}},
		"name and id":     {"connections: { code: {}, " + conGithub + ": {} }\n", []string{"two entries"}},
		"shared name":     {"rules: [ { match: { op: { id: [&x code] }, connection: [*x] } } ]\n", []string{"anchors"}},
		"anchored name":   {"rules: [ { match: { connection: [&x code], op: { id: [*x] } } } ]\n", []string{"anchors"}},
		"shared list":     {"rules: [ { match: { op: { id: &x [code] }, connection: *x } } ]\n", []string{"anchors"}},
		"shared mapping":  {"trust: { connectors: &x { code: {} }, connections: *x }\n", []string{"anchors"}},
		"merged entries":  {"modes: { connections: { <<: { code: {} } } }\n", []string{"merge keys"}},
		"escaped name":    {"connections: { \"c\\x6fde\": {} }\n", []string{"plainly"}},
		"wrong connector": {"connections: { github@work: {} }\n", []string{"no connection"}},
	} {
		got, errs := ResolveNames([]byte(tc.src), namedCons)
		if got != nil || len(errs) != len(tc.want) {
			t.Errorf("%s: %d errors %v, source %q", name, len(errs), errs, got)
			continue
		}
		for i, w := range tc.want {
			if !strings.Contains(errs[i].Error(), w) || !strings.Contains(errs[i].Error(), "line ") {
				t.Errorf("%s: %q doesn't say %q and the line", name, errs[i].Error(), w)
			}
		}
	}
}

// A rule reached through two aliases is rewritten once, and lines are counted as YAML counts them.
func TestResolveNamesPlaces(t *testing.T) {
	for _, src := range []string{
		"rules: [ &r { match: { connection: code } }, *r ]\n",
		"x: é\r\nrules:\r\n  - { reason: \"日本\", match: { connection: code } }\r\n",
		"rules: [ { match: { connection: code } } ] # one\u2028# two\nmodes: { connections: { code: {} } }\n",
	} {
		got, errs := ResolveNames([]byte(src), namedCons)
		want := strings.ReplaceAll(src, "code", conGithub)
		if len(errs) > 0 || string(got) != want {
			t.Errorf("%q: %v\n%s", src, errs, got)
		}
	}
}

// A removed connection's name still leads to it until another takes it.
func TestResolveNamesRemoved(t *testing.T) {
	got, errs := ResolveNames([]byte("connections: { code: {} }\n"), namedCons[3:])
	if len(errs) > 0 || !strings.Contains(string(got), conGone) {
		t.Fatalf("%v %s", errs, got)
	}
	back, errs := WithNames([]byte("connections: { "+conGone+": {} }\n"), namedCons)
	if len(errs) > 0 || !strings.Contains(string(back), conGone) {
		t.Fatalf("a removed connection got the name another has: %v %s", errs, back)
	}
}

// A finding points at the place in the text its author wrote, not at that of the text with ids in it.
func TestWrittenColumn(t *testing.T) {
	src := []byte("version: 1\nconnections: { work: { é: 1 }, code: { here: 2 } }\n")
	out, cuts, errs := resolveNames(src, []ConnectionName{{ID: conSlack, Label: "work"}, {ID: conGithub, Label: "code"}})
	if len(errs) > 0 || len(cuts) != 2 {
		t.Fatalf("%v %v", cuts, errs)
	}
	column := func(b []byte, what string) int {
		before, _, found := strings.Cut(strings.Split(string(b), "\n")[1], what)
		if !found {
			t.Fatalf("no %q in %s", what, b)
		}
		return utf8.RuneCountInString(before) + 1
	}
	for in, want := range map[string]string{"connections": "connections", conSlack: "work", "é": "é", conGithub: "code", "here": "here"} {
		if got := writtenColumn(src, out, cuts, 2, column(out, in)); got != column(src, want) {
			t.Errorf("%s: column %d, want %d", want, got, column(src, want))
		}
	}
}
