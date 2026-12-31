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
	return mustPolicy(t, "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: full-access, "+ws+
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
	p := mustPolicy(t, "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: full-access, marked: follow }\n"+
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
// of its own, as the workspace's may be looser. A shortcut sets neither.
func TestReachIsStoredOnlyWhenSet(t *testing.T) {
	stored := func(src string) string {
		d, _, err := parse([]byte("version: 1\nconnections: { gh: {} }\npermissions: { shortcut: full-access" + src + " }\n"))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(d.Permissions)
		return string(b)
	}
	if a, b := stored(""), stored(", marked: own_choice, tool_definitions: pinned, unknown: deny"); a != b || strings.Contains(a, "marked") {
		t.Errorf("%s\n%s", a, b)
	}
	if s := stored(", marked: follow, services: { gh: { marked: own_choice, tool_definitions: pinned } }"); !strings.Contains(s, `"own_choice"`) || !strings.Contains(s, `"pinned"`) {
		t.Error(s)
	}
	for _, bad := range []string{"marked: maybe", "tool_definitions: all", "services: { gh: { marked: allow } }", "services: { gh: { tool_definitions: 1.0 } }"} {
		if _, _, err := parse([]byte("version: 1\nconnections: { gh: {} }\npermissions: { shortcut: full-access, " + bad + " }\n")); err == nil {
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
		{"marked of one", doc("", ""), doc("", "marked: follow"), "permissions for github-org: marked actions", true},
		{"tools", doc("", ""), doc("tool_definitions: any,", ""), "permissions.tool_definitions lets", false},
		{"tools of one", doc("", ""), doc("", "tool_definitions: any"), "permissions for github-org: tools run", false},
		{"unknown", doc("unknown: reads_ask,", ""), doc("unknown: allow,", ""), "permissions.unknown is looser", false},
		{"unknown of one", doc("", ""), doc("", "unknown: allow"), "unknown requests are looser", false},
	} {
		if rs := WideningReasons(c.prev, c.next); !slices.ContainsFunc(rs, func(r string) bool { return strings.Contains(r, c.want) }) {
			t.Errorf("%s: %q", c.name, rs)
		}
		if rs := WideningReasons(c.next, c.prev); len(rs) != 0 {
			t.Errorf("%s taken back: %q", c.name, rs)
		}
		if rs := SetupExcludedReasons(c.prev, c.next); (len(rs) == 0) != c.setup {
			t.Errorf("%s in setup mode: %q", c.name, rs)
		}
	}
	added := mustDoc(t, "connections: { github-org: {}, new: {} }\npermissions: { shortcut: full-access, marked: follow, tool_definitions: any }\n")
	rs := WideningReasons(mustDoc(t, "connections: { github-org: {} }\npermissions: { shortcut: full-access, marked: follow, tool_definitions: any }\n"), added)
	for _, want := range []string{"permissions for new: marked actions follow their categories", "permissions for new: tools run on any definition, reviewed or not"} {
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
	prev := mustDoc(t, "connections: { mine: {}, team: {} }\npermissions: { shortcut: full-access }\n"+own)
	next := mustDoc(t, "connections: { mine: {}, team: {} }\npermissions: { shortcut: full-access, marked: follow, tool_definitions: any }\n"+own)
	ix := OpIndex{"mine": {core.OpsExplicit: {Own: []string{"github.search.issues", "github.search.code"}},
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
		if len(errs) > 0 || eff.AnyToolDefinition("mine") != any || !eff.AnyToolDefinition("team") {
			t.Errorf("%s: any definition %v, %v, %v", when, eff.AnyToolDefinition("mine"), eff.AnyToolDefinition("team"), errs)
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
		return mustDoc(t, "connections: { mine: {}, team: {} }\npermissions: { shortcut: full-access, unknown: "+unknown+" }\n")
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
	ix := OpIndex{"github-org": {"github.issue.close": {Own: []string{"write"}, coversExplicit: true}}}
	const looser = "permissions for github-org: the override of github.issue.close is looser"
	for marked, want := range map[string]bool{MarkedOwnChoice: true, MarkedFollow: false} {
		ws := "write: ask, marked: " + marked + ","
		prev := reachPolicy(t, ws, "").Document()
		next := reachPolicy(t, ws, "ops: { github.issue.close: { permission: ask, categories: [write] } }").Document()
		if got := wideningReasons(prev, next, ix); slices.Contains(got, looser) != want {
			t.Errorf("%s: %q", marked, got)
		}
	}
}
