package policy

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
)

func reachPolicy(t *testing.T, ws, svc string) *Policy {
	t.Helper()
	return mustPolicy(t, "version: 1\nconnections: { github-org: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: allow, "+ws+
		" services: { github-org: { "+svc+" } } }\n")
}

// Marked actions follow their categories only where the settings say so, for the workspace or one connection, and never
// past a category that asks or refuses, an action's own setting or a rule.
func TestMarkedActions(t *testing.T) {
	search := desc(op("github.search.issues", "read", 1), func(d *core.Descriptor) { d.Op.Explicit = true })
	rawSearch := desc(raw("GET", "/search/issues"), func(d *core.Descriptor) {
		d.Op = &core.OpRef{ID: "github.search.issues", Version: 1, Kind: "read", Risk: 1, Effects: []string{}, Explicit: true, ClassifiedBy: "op"}
	})
	for _, c := range []struct {
		ws, svc string
		want    core.Outcome
	}{
		{"", "", core.OutcomeDeny},
		{"marked: own_choice,", "", core.OutcomeDeny},
		{"marked: follow,", "", core.OutcomeAllow},
		{"", "marked: follow", core.OutcomeAllow},
		{"marked: follow,", "marked: own_choice", core.OutcomeDeny},
		{"marked: follow,", "read: ask", core.OutcomeAsk},
		{"marked: follow,", "read: deny", core.OutcomeDeny},
		{"marked: follow,", "ops: { github.search.issues: deny }", core.OutcomeDeny},
	} {
		p := reachPolicy(t, c.ws, c.svc)
		for name, d := range map[string]core.Descriptor{"the op": search, "a raw request": rawSearch} {
			if got := decide(p, d); got.Outcome != c.want {
				t.Errorf("%s with %q, %q: %+v, want %s", name, c.ws, c.svc, got, c.want)
			}
		}
	}
	p := mustPolicy(t, "version: 1\nconnections: { github-org: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: allow, marked: follow }\n"+
		"rules: [{ id: no-search, match: { op: { id: [github.search.issues] } }, outcome: deny }]\n")
	if got := decide(p, search); got.Outcome != core.OutcomeDeny || got.Rules[0] != "no-search" {
		t.Errorf("a rule: %+v", got)
	}
}

// Under unknown: allow a request kelso doesn't recognise follows the categories, a change the strictest of every write
// category, and nobody is asked. A tool that a pattern describes but that isn't pinned still asks: that is what
// tool_definitions decides.
func TestUnknownAllow(t *testing.T) {
	post, get := desc(raw("POST", "/x")), desc(raw("GET", "/x"))
	unpinned := desc(mcpUnknown, func(d *core.Descriptor) { d.MCP.Unpinned = true })
	for _, c := range []struct {
		name, svc string
		d         core.Descriptor
		want      core.Outcome
	}{
		{"a change", "unknown: allow", post, core.OutcomeAllow},
		{"a read", "unknown: allow", get, core.OutcomeAllow},
		{"a mutation", "unknown: allow", desc(gql("mutation", "deleteRepo")), core.OutcomeAllow},
		{"a tool", "unknown: allow", desc(mcpUnknown), core.OutcomeAllow},
		{"a tool that isn't pinned", "unknown: allow", unpinned, core.OutcomeAsk},
		{"a change with one category asking", "unknown: allow, outward: ask", post, core.OutcomeAsk},
		{"a change with one category refused", "unknown: allow, high_risk: deny", post, core.OutcomeDeny},
		{"a read with reads refused", "unknown: allow, read: deny", get, core.OutcomeDeny},
		{"a change after untrusted text", "unknown: allow, steering: ask", desc(raw("POST", "/x"), taint(core.TaintBase)), core.OutcomeDeny},
		{"a change where it is set stricter", "unknown: reads_ask", post, core.OutcomeAsk},
	} {
		if got := decide(reachPolicy(t, "unknown: allow,", c.svc), c.d); got.Outcome != c.want {
			t.Errorf("%s: %+v, want %s", c.name, got, c.want)
		}
	}
}

// The defaults are stored empty, so a version stored before the settings keeps its hash; a connection keeps a strict value
// of its own, as the workspace's may be looser.
func TestReachIsStoredOnlyWhenSet(t *testing.T) {
	stored := func(src string) string {
		d, _, err := parseNamed([]byte("version: 1\nconnections: { gh: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: allow" + src + " }\n"))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(d.Permissions)
		return string(b)
	}
	if a, b := stored(""), stored(", marked: own_choice, tool_definitions: pinned, unknown: deny, sensitive: hold"); a != b || strings.Contains(a, "marked") || strings.Contains(a, "sensitive") {
		t.Errorf("%s\n%s", a, b)
	}
	if s := stored(", marked: follow, services: { gh: { marked: own_choice, tool_definitions: pinned } }"); !strings.Contains(s, `"own_choice"`) || !strings.Contains(s, `"pinned"`) {
		t.Error(s)
	}
	for _, bad := range []string{"marked: maybe", "tool_definitions: all", "sensitive: pass", "services: { gh: { sensitive: drop } }", "services: { gh: { marked: allow } }", "services: { gh: { tool_definitions: 1.0 } }"} {
		if _, _, err := parseNamed([]byte("version: 1\nconnections: { gh: {} }\npermissions: { shortcut: full-access, " + bad + " }\n")); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// Letting marked actions follow and letting tools run on any definition are loosenings, for the workspace, a connection and
// a new one; taking it back isn't. Setup mode may do neither the second nor let unknown changes run alone.
func TestReachIsALoosening(t *testing.T) {
	doc := func(ws, svc string) *Document { return reachPolicy(t, ws, svc).Document() }
	for _, c := range []struct {
		name       string
		prev, next *Document
		want       string
		setup      bool // setup mode may do it
	}{
		{"marked", doc("", ""), doc("marked: follow,", ""), "permissions.marked lets", true},
		{"marked of one", doc("", ""), doc("", "marked: follow"), "permissions for github-org: actions that reach further", true},
		{"tools", doc("", ""), doc("tool_definitions: any,", ""), "permissions.tool_definitions lets", false},
		{"tools of one", doc("", ""), doc("", "tool_definitions: any"), "permissions for github-org: tools run", false},
		{"sensitive", doc("", ""), doc("sensitive: mark,", ""), "permissions.sensitive lets", false},
		{"sensitive of one", doc("", ""), doc("", "sensitive: mark"), "permissions for github-org: the setting for sensitive text lets", false},
		{"unknown", doc("unknown: reads_ask,", ""), doc("unknown: allow,", ""), "permissions.unknown is looser", false},
		{"unknown of one", doc("", ""), doc("", "unknown: allow"), "unknown requests are looser", false},
	} {
		if rs := allByLabel(WideningReasons(c.prev, c.next)); !slices.ContainsFunc(rs, func(r string) bool { return strings.Contains(r, c.want) }) {
			t.Errorf("%s: %q", c.name, rs)
		}
		if rs := WideningReasons(c.next, c.prev); len(rs) != 0 {
			t.Errorf("%s taken back: %q", c.name, rs)
		}
		if rs := SetupExcludedReasons(c.prev, c.next); (len(rs) == 0) != c.setup {
			t.Errorf("%s in setup mode: %q", c.name, rs)
		}
	}
	added := mustDoc(t, "connections: { github-org: {}, new: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: allow, marked: follow, tool_definitions: any }\n")
	rs := allByLabel(WideningReasons(mustDoc(t, "connections: { github-org: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: allow, marked: follow, tool_definitions: any }\n"), added))
	for _, want := range []string{"permissions for new: actions that reach further than usual, such as a search over everything, follow their categories", "permissions for new: tools run on any definition, reviewed or not"} {
		if !slices.Contains(rs, want) {
			t.Errorf("a new connection: %q", rs)
		}
	}
}

// A personal connection keeps both strict values when somebody else loosens the workspace, until its owner drops the kept
// rules: the connection's marked actions still need their own choice, also one that appears later, and what a rule allowed
// by name before still runs.
func TestKeptReach(t *testing.T) {
	const own = "rules: [{ id: named, match: { op: { id: [github.search.code] } }, outcome: allow }]\n"
	prev := mustDoc(t, "connections: { mine: {}, team: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: allow }\n"+own)
	next := mustDoc(t, "connections: { mine: {}, team: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: allow, marked: follow, tool_definitions: any }\n"+own)
	ix := OpIndex{string(mineID): {core.OpsExplicit: {Own: []string{"github.search.issues", "github.search.code"}},
		"github.search.issues": {Own: []string{"read"}}, "github.search.code": {Own: []string{"read"}}}}
	con, e := withKept(prev, next, mine(nil), ix)
	if len(e.keep) != 2 || len(e.refused)+len(e.loosened) != 0 {
		t.Fatalf("%+v", e)
	}
	marked := func(id string) func(*core.Descriptor) {
		return func(d *core.Descriptor) { op(id, "read", 1)(d); d.Op.Explicit = true }
	}
	check := func(when string, con PersonalConnection, want core.Outcome, any bool) {
		t.Helper()
		for id, want := range map[string]core.Outcome{"github.search.issues": want, "github.search.later": want, "github.search.code": core.OutcomeAllow} {
			if got := decideMine(t, next, con, marked(id)); got.Outcome != want {
				t.Errorf("%s: %s: %+v, want %s", when, id, got, want)
			}
		}
		p, err := Compile(next)
		if err != nil {
			t.Fatal(err)
		}
		eff, errs := p.WithPersonal([]PersonalConnection{con})
		if len(errs) > 0 || eff.AnyToolDefinition(core.ConnectionRef{ID: mineID}) != any || !eff.AnyToolDefinition(core.ConnectionRef{ID: conID("team")}) {
			t.Errorf("%s: any definition %v, %v, %v", when, eff.AnyToolDefinition(core.ConnectionRef{ID: mineID}), eff.AnyToolDefinition(core.ConnectionRef{ID: conID("team")}), errs)
		}
	}
	check("kept", con, core.OutcomeDeny, false)
	check("the owner follows", mine(nil), core.OutcomeAllow, true)
	// Kept once: the next loosening by somebody else adds nothing.
	if again := effectOnOthers(prev, next, con, ix, false, testkit.Epoch); len(again.keep) != 0 {
		t.Errorf("kept again: %+v", again.keep)
	}
}

// Changes kelso doesn't recognise go on asking on a personal connection when somebody else lets them run: they are neither
// allowed nor refused.
func TestKeptUnknownAsk(t *testing.T) {
	doc := func(unknown string) *Document {
		return mustDoc(t, "connections: { mine: {}, team: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: allow, unknown: "+unknown+" }\n")
	}
	con, _ := withKept(doc("reads_ask"), doc("allow"), mine(nil), nil)
	for method, want := range map[string]core.Outcome{"POST": core.OutcomeAsk, "GET": core.OutcomeAllow} {
		if got := decideMine(t, doc("allow"), con, raw(method, "/x")); got.Outcome != want {
			t.Errorf("%s: %+v, want %s", method, got, want)
		}
	}
}

// Asking for an action that covers a marked one is a loosening where the marked one needed its own choice, and none where
// it followed its category.
func TestAskOverACoveredMarkedAction(t *testing.T) {
	ix := OpIndex{string(conID("github-org")): {"github.issue.close": {Own: []string{"write"}, coversExplicit: true}}}
	const looser = "permissions for github-org: the override of github.issue.close is looser"
	for marked, want := range map[string]bool{MarkedOwnChoice: true, MarkedFollow: false} {
		doc := func(svc string) *Document {
			return mustDoc(t, "connections: { github-org: {} }\npermissions: { read: allow, write: ask, outward: allow, high_risk: allow, marked: "+marked+
				", services: { github-org: { "+svc+" } } }\n")
		}
		prev, next := doc(""), doc("ops: { github.issue.close: { permission: ask, categories: [write] } }")
		if got := wideningReasons(prev, next, ix); slices.Contains(allByLabel(got), looser) != want {
			t.Errorf("%s: %q", marked, got)
		}
	}
}

// Under unknown: allow a change kelso doesn't recognise still asks where somebody set an action stricter that it may be: a
// single action or a rule that names actions. Nothing stricter, nothing asked. A rule of one's own that allows unknown
// requests outweighs that, and no refusal.
func TestUnknownAllowAsksWhereAnActionIsStricter(t *testing.T) {
	const wayOut = "{ id: out, match: { op: { known: false } }, outcome: allow }"
	named := `[{ id: r, match: { op: { id: [github.pull.merge] } }, outcome: deny }]`
	for _, c := range []struct {
		name, svc, rules string
		want             core.Outcome
	}{
		{"nothing stricter", "", "[]", core.OutcomeAllow},
		{"an action forbidden", "ops: { github.pull.merge: deny }", "[]", core.OutcomeAsk},
		{"an action that asks", "ops: { github.pull.merge: { permission: ask, categories: [high_risk] } }", "[]", core.OutcomeAsk},
		{"an action allowed", "ops: { github.pull.merge: { permission: allow, categories: [high_risk] } }", "[]", core.OutcomeAllow},
		{"a rule on an action", "", named, core.OutcomeAsk},
		{"a rule on an effect", "", `[{ id: r, match: { op: { effects: [destructive] } }, outcome: deny }]`, core.OutcomeAsk},
		{"a rule on every write", "", `[{ id: r, match: { op: { kind: [write] } }, outcome: ask }]`, core.OutcomeAsk},
		{"a rule on reads", "", `[{ id: r, match: { op: { kind: [read] } }, outcome: ask }]`, core.OutcomeAllow},
		{"a condition on an action", "", `[{ id: r, match: {}, when: 'op.id == "github.pull.merge"', outcome: deny }]`, core.OutcomeAsk},
		{"a rule on another connection", "", `[{ id: r, match: { connection: { label: [other] }, op: { id: [github.pull.merge] } }, outcome: deny }]`, core.OutcomeAllow},
		{"a rule on typed calls alone", "", `[{ id: r, match: { tier: [op], op: { id: [github.pull.merge] } }, outcome: deny }]`, core.OutcomeAllow},
		{"a rule on known actions", "", `[{ id: r, match: { op: { known: true } }, outcome: ask }]`, core.OutcomeAllow},
		{"the way out of an action", "ops: { github.pull.merge: deny }", "[" + wayOut + "]", core.OutcomeAllow},
		{"the way out of a rule", "", "[" + wayOut + ", " + named[1:], core.OutcomeAllow},
		{"no way out of a refusal", "ops: { github.pull.merge: deny }", "[" + wayOut + ", { id: d, match: { tier: [http, graphql] }, outcome: deny }]", core.OutcomeDeny},
		{"no way out of a category", "ops: { github.pull.merge: deny }, high_risk: ask", "[" + wayOut + "]", core.OutcomeAsk},
	} {
		p := mustPolicy(t, "version: 1\nconnections: { github-org: {}, other: {} }\npermissions: { shortcut: full-access, unknown: allow, services: { github-org: { "+
			c.svc+" } } }\nrules: "+c.rules+"\n")
		for door, d := range map[string]core.Descriptor{"a mutation": desc(gql("mutation", "mergePullRequest")), "a raw request": desc(raw("DELETE", "/x"))} {
			got := decide(p, d)
			if got.Outcome != c.want {
				t.Errorf("%s, %s: %+v, want %s", c.name, door, got, c.want)
			}
			if c.want == core.OutcomeAsk && !strings.Contains(c.svc, "high_risk: ask") && !strings.Contains(strings.Join(got.Reasons, " "), "kelso can't tell") {
				t.Errorf("%s, %s doesn't say why it asks: %q", c.name, door, got.Reasons)
			}
		}
		if got := decide(p, desc(gql("query", "viewer"))); got.Outcome != core.OutcomeAllow && c.want != core.OutcomeDeny {
			t.Errorf("%s: an unknown read: %+v", c.name, got)
		}
	}
}

// A refusal by path or GraphQL root holds for that door alone; one that names the op holds at each where kelso recognises it.
func TestUnknownAllowRefusalByDoor(t *testing.T) {
	at := func(rule string) *Policy {
		return mustPolicy(t, "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: full-access, unknown: allow }\nrules: [{ id: r, match: { "+
			rule+" }, outcome: deny }]\n")
	}
	path, root := raw("DELETE", "/x"), gql("mutation", "mergePullRequest")
	for _, c := range []struct {
		rule       string
		path, root core.Outcome
	}{
		{"http: { methods: [DELETE], path: [/x] }", core.OutcomeDeny, core.OutcomeAllow},
		{"graphql: { roots: [mergePullRequest] }", core.OutcomeAllow, core.OutcomeDeny},
		{"op: { id: [github.pull.merge] }", core.OutcomeAsk, core.OutcomeAsk},
	} {
		p := at(c.rule)
		if a, b := decide(p, desc(path)).Outcome, decide(p, desc(root)).Outcome; a != c.path || b != c.root {
			t.Errorf("%s: raw %s, mutation %s; want %s, %s", c.rule, a, b, c.path, c.root)
		}
	}
}

// The owner of a personal connection can't set aside what the workspace forbids there by allowing unknown requests, and the
// workspace can't set aside what the owner forbids; a workspace rule by somebody else leaves the owner's connection asking.
func TestUnknownAllowOnAPersonalConnection(t *testing.T) {
	ws := func(ops, rules string) *Document {
		return mustDoc(t, "connections: { mine: {}, team: {} }\npermissions: { shortcut: full-access, unknown: allow, services: { mine: { "+ops+" } } }\nrules: ["+rules+"]\n")
	}
	const wayOut = "{ id: out, match: { op: { known: false } }, outcome: allow }"
	const forbid = "ops: { github.repo.delete: deny }"
	own := func(rules string) PersonalConnection {
		return mine(mustEntry(t, `{"rules": [`+rules+`]}`))
	}
	const ownOut = `{"id": "out", "match": {"op": {"known": false}}, "outcome": "allow"}`
	const ownNo = `{"id": "no", "match": {"op": {"id": ["github.repo.delete"]}}, "outcome": "deny"}`
	post := func(d *core.Descriptor) { raw("POST", "/x")(d) }
	for _, c := range []struct {
		name string
		d    *Document
		con  PersonalConnection
		want core.Outcome
	}{
		{"the owner's way out of the workspace's", ws(forbid, ""), own(ownOut), core.OutcomeAsk},
		{"the workspace's way out of the owner's", ws("", wayOut), own(ownNo), core.OutcomeAsk},
		{"the owner's way out of the owner's", ws("", ""), own(ownNo + "," + ownOut), core.OutcomeAllow},
		{"the workspace's way out of the workspace's", ws(forbid, wayOut), mine(nil), core.OutcomeAllow},
	} {
		if got := decideMine(t, c.d, c.con, post); got.Outcome != c.want {
			t.Errorf("%s: %+v, want %s", c.name, got, c.want)
		}
	}
	con, _ := withKept(ws(forbid, ""), ws(forbid, wayOut), mine(nil), nil)
	if got := decideMine(t, ws(forbid, wayOut), con, post); got.Outcome != core.OutcomeAsk {
		t.Errorf("a way out somebody else wrote: %+v", got)
	}
}

// An exception that somebody else adds changes nothing about which unknown changes ask on the owner's connection: what asked
// before still does, also beside an older exception for other calls, and what ran still runs.
func TestLaterExceptionLeavesOthersAsTheyWere(t *testing.T) {
	const blanket = "{ id: all, match: { op: { known: false } }, outcome: allow }"
	const gets = "{ id: gets, match: { op: { known: false }, http: { methods: [GET] } }, outcome: allow }"
	const posts = "{ id: posts, match: { op: { known: false }, http: { methods: [POST], path: [/ok] } }, outcome: allow }"
	const forbid = "ops: { github.repo.delete: deny }"
	const typed = "{ id: typed, match: { tier: [op], op: { id: [github.repo.delete] } }, outcome: deny }"
	const untyped = "{ id: any, match: { op: { id: [github.repo.delete] } }, outcome: deny }"
	for _, c := range []struct {
		name, ops, before, path string
		added                   string
		want                    core.Outcome
	}{
		{"nothing before", forbid, "", "/x", blanket, core.OutcomeAsk},
		{"an exception for reads before", forbid, gets, "/x", blanket, core.OutcomeAsk},
		{"an exception for other changes before", forbid, posts, "/x", blanket, core.OutcomeAsk},
		{"an exception for this change before", forbid, posts, "/ok", blanket, core.OutcomeAllow},
		{"a conditional exception for this change before", forbid, "{ id: cond, match: { op: { known: false } }, when: 'tier == \"http\"', outcome: allow }", "/x", blanket, core.OutcomeAllow},
		{"a condition", forbid, "", "/x", `{ id: all, match: { op: { known: false } }, when: 'tier == "http"', outcome: allow }`, core.OutcomeAsk},
		{"a rule on typed calls alone", "", typed, "/x", blanket, core.OutcomeAllow},
		{"a rule on an action", "", untyped, "/x", blanket, core.OutcomeAsk},
		{"nothing stricter", "", "", "/x", blanket, core.OutcomeAllow},
	} {
		doc := func(rules ...string) *Document {
			rules = slices.DeleteFunc(rules, func(r string) bool { return r == "" })
			return mustDoc(t, "connections: { mine: {}, team: {} }\npermissions: { shortcut: full-access, unknown: allow, services: { mine: { "+c.ops+" } } }\nrules: ["+strings.Join(rules, ", ")+"]\n")
		}
		post := raw("POST", c.path)
		prev, next := doc(c.before), doc(c.before, c.added)
		if got := decideMine(t, prev, mine(nil), post).Outcome; got != c.want {
			t.Fatalf("%s: before, %s, want %s", c.name, got, c.want)
		}
		con, e := withKept(prev, next, mine(nil), nil)
		if got := decideMine(t, next, con, post); got.Outcome != c.want || got.Approvers.Reviewers {
			t.Errorf("%s: after, %+v, want %s; kept %+v", c.name, got, c.want, e.keep)
		}
		if c.ops == "" && c.want == core.OutcomeAllow && len(e.keep) != 0 {
			t.Errorf("%s: nothing asked, yet something is kept: %+v", c.name, e.keep)
		}
		if again, e := withKept(prev, next, con, nil); len(e.keep) != 0 || decideMine(t, next, again, post).Outcome != c.want {
			t.Errorf("%s: kept twice: %+v", c.name, e.keep)
		}
		if got := decideMine(t, next, mine(nil), post).Outcome; got != core.OutcomeAllow {
			t.Errorf("%s: once its owner took it over, %s", c.name, got)
		}
	}
}

// Somebody else who edits an exception that holds on the owner's connection starts no question there unless the new one is
// wider for it. One that still waits for the owner holds nowhere, so a narrower form of it waits too.
func TestEditedExceptionStartsNoQuestion(t *testing.T) {
	doc := func(rules ...string) *Document {
		return mustDoc(t, "connections: { mine: {}, team: {} }\npermissions: { shortcut: full-access, unknown: allow, services: { mine: { ops: { github.repo.delete: deny } } } }\nrules: ["+
			strings.Join(rules, ", ")+"]\n")
	}
	rule := func(match, when string) string {
		if when != "" {
			when = ", when: '" + when + "'"
		}
		return "{ id: out, match: { op: { known: false }" + match + " }" + when + ", outcome: allow }"
	}
	const (
		get    = ", http: { methods: [GET] }"
		post   = ", http: { methods: [POST] }"
		both   = ", http: { methods: [GET, POST] }"
		onX    = ", http: { methods: [POST], path: [/x] }"
		person = ", principal: { kind: [agent] }"
	)
	for _, c := range []struct {
		name, before, after string
		want                core.Outcome
	}{
		{"for one more connection", rule(", connection: [mine]", ""), rule(", connection: [mine, team]", ""), core.OutcomeAllow},
		{"for this connection alone", rule("", ""), rule(", connection: [mine]", ""), core.OutcomeAllow},
		{"for one method", rule("", ""), rule(post, ""), core.OutcomeAllow},
		{"for fewer methods", rule(both, ""), rule(post, ""), core.OutcomeAllow},
		{"for one path", rule(post, ""), rule(onX, ""), core.OutcomeAllow},
		{"on a condition", rule("", ""), rule("", `tier == "http"`), core.OutcomeAllow},
		{"for more methods", rule(get, ""), rule(both, ""), core.OutcomeAsk},
		{"for every path", rule(onX, ""), rule(post, ""), core.OutcomeAsk},
		{"for every method", rule(post, ""), rule("", ""), core.OutcomeAsk},
		{"for everybody", rule(person, ""), rule("", ""), core.OutcomeAsk},
		{"without its condition", rule("", `tier == "http"`), rule("", ""), core.OutcomeAsk},
		{"for another connection's", rule(", connection: [team]", ""), rule("", ""), core.OutcomeAsk},
	} {
		con, e := withKept(doc(c.before), doc(c.after), mine(nil), nil)
		if got := decideMine(t, doc(c.after), con, raw("POST", "/x")); got.Outcome != c.want {
			t.Errorf("%s: %+v, want %s; kept %+v", c.name, got, c.want, e.keep)
		}
	}
	wide, narrow := doc(rule("", "")), doc(rule(post, ""))
	waiting, _ := withKept(doc(), wide, mine(nil), nil)
	con, _ := withKept(wide, narrow, waiting, nil)
	if got := decideMine(t, narrow, con, raw("POST", "/x")); got.Outcome != core.OutcomeAsk {
		t.Errorf("a narrower form of one that waits: %+v", got)
	}
}

// A kept rule that its owner changed stands for no strict value any more, so the next loosening keeps one again.
func TestReachIsKeptAgain(t *testing.T) {
	doc := func(v string) *Document {
		return mustDoc(t, "connections: { mine: {}, team: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: allow"+v+" }\n")
	}
	for name, loose := range map[string]string{keptMarked: ", marked: follow", keptTools: ", tool_definitions: any", keptHold: ", sensitive: mark"} {
		con, e := withKept(doc(""), doc(loose), mine(nil), nil)
		if len(e.keep) != 1 {
			t.Fatalf("%s: %+v", name, e.keep)
		}
		edited := *con.Entry
		edited.Rules = slices.Clone(edited.Rules)
		edited.Rules[0].Reason = "mine"
		con.Entry = ownKept(&edited, *con.Entry)
		if _, e = withKept(doc(""), doc(loose), con, nil); len(e.keep) != 1 || !strings.HasPrefix(e.keep[0].ID, keptPrefix+name) {
			t.Errorf("%s: after the owner's change nothing is kept: %+v", name, e.keep)
		}
	}
}

// Full access is written out as values, for the workspace and one connection: whatever is set beside it stays, any other
// shortcut sets the defaults, and settings that allow all four without the values (older versions) aren't widened.
func TestFullAccessWritesOutItsReach(t *testing.T) {
	full, strict := core.PermissionReach{Marked: "follow", Unknown: "allow", ToolDefinitions: "any", Sensitive: "mark"}, core.PermissionReach{Marked: "own_choice", Unknown: "deny", ToolDefinitions: "pinned", Sensitive: "hold"}
	search := desc(op("github.search.issues", "read", 1), func(d *core.Descriptor) { d.Op.Explicit = true })
	for _, c := range []struct {
		name, src string
		ws, svc   core.PermissionReach
		want      core.Outcome // of a marked read on github-org
	}{
		{"the workspace", "connections: { github-org: {} }\npermissions: { shortcut: full-access }", full, full, core.OutcomeAllow},
		{"one connection", "connections: { github-org: {} }\npermissions: { shortcut: trusted-writes, services: { github-org: { shortcut: full-access } } }", strict, full, core.OutcomeAllow},
		{"a connection as it is added", "connections: { github-org: { shortcut: full-access } }", strict, full, core.OutcomeAllow},
		{"another shortcut under full access", "connections: { github-org: { shortcut: trusted-writes } }\npermissions: { shortcut: full-access }", full, strict, core.OutcomeDeny},
		{"a value set beside it", "connections: { github-org: {} }\npermissions: { shortcut: full-access, marked: own_choice, unknown: reads }", core.PermissionReach{Marked: "own_choice", Unknown: "reads", ToolDefinitions: "any", Sensitive: "mark"},
			core.PermissionReach{Marked: "own_choice", Unknown: "reads", ToolDefinitions: "any", Sensitive: "mark"}, core.OutcomeDeny},
		{"the four from before", "connections: { github-org: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: allow }", strict, strict, core.OutcomeDeny},
	} {
		p := mustPolicy(t, "version: 1\n"+c.src+"\n")
		perms := p.Document().Permissions
		if ws, svc := perms.reach(""), perms.reach(string(conID("github-org"))); ws != c.ws || svc != c.svc {
			t.Errorf("%s: the workspace %+v, the connection %+v", c.name, ws, svc)
		}
		if got := decide(p, search); got.Outcome != c.want {
			t.Errorf("%s: %+v, want %s", c.name, got, c.want)
		}
	}
}

// An owner's entry holds the shortcut's word, so the word alone means what it did before there were the three values, and
// the values stand beside it. An admin's setting for the connection caps them like the four.
func TestPersonalEntryReach(t *testing.T) {
	const all = `"marked": "follow", "unknown": "allow", "tool_definitions": "any", "sensitive": "mark"`
	for _, c := range []struct{ name, ws, entry, want string }{
		{"the word alone", "", `{"shortcut": "full-access"}`, "own_choice deny pinned hold"},
		{"with the values", "", `{"shortcut": "full-access", ` + all + `}`, "follow allow any mark"},
		{"left out, the workspace's", "marked: follow, unknown: reads,", `{"shortcut": "full-access"}`, "follow reads pinned hold"},
		{"stricter than the workspace", "marked: follow, unknown: allow, tool_definitions: any, sensitive: mark,",
			`{"shortcut": "trusted-writes", "marked": "own_choice", "unknown": "deny", "tool_definitions": "pinned", "sensitive": "hold"}`, "own_choice deny pinned hold"},
		{"capped by the admin's for it", "services: { mine: { marked: own_choice, unknown: reads, tool_definitions: pinned, sensitive: hold } },",
			`{"shortcut": "full-access", ` + all + `}`, "own_choice reads pinned hold"},
		{"stricter than the admin's for it", "services: { mine: { marked: follow, unknown: allow, tool_definitions: any, sensitive: mark } },",
			`{"shortcut": "full-access", "unknown": "reads"}`, "follow reads any mark"},
	} {
		doc := mustDoc(t, "connections: { mine: {} }\npermissions: { "+c.ws+" read: allow, write: allow, outward: allow, high_risk: allow }\n")
		e := mustEntry(t, c.entry)
		r := mergePersonal(doc, []PersonalConnection{mine(e)}).Permissions.reach(string(mineID))
		if got := r.Marked + " " + r.Unknown + " " + r.ToolDefinitions + " " + r.Sensitive; got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
		b, err := e.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		if again := mustEntry(t, string(b)); again.Marked != e.Marked || again.Unknown != e.Unknown || again.ToolDefinitions != e.ToolDefinitions || again.Sensitive != e.Sensitive {
			t.Errorf("%s: stored as %s", c.name, b)
		}
	}
	for _, bad := range []string{`{"marked": "follow"}`, `{"rules": [], "unknown": "allow"}`, `{"shortcut": "full-access", "tool_definitions": "all"}`, `{"shortcut": "full-access", "sensitive": "no"}`, `{"sensitive": "mark"}`,
		`{"shortcut": "full-access", "unknown": "yes"}`} {
		if _, err := ParsePersonalEntry([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
