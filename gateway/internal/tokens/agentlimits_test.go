package tokens_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// limited is an agent that reads in a, does anything in b, and lent what it has to a helper.
type limited struct {
	*env
	a, b, c string // connections; the agent has no c
	agent   core.AgentID
	web     core.Principal
	token   map[string]func() (core.Principal, error) // what each of its tokens may do now
}

func (e *env) limitedAgent() limited {
	e.t.Helper()
	l := limited{env: e, a: e.connection("slack-a"), b: e.connection("slack-b"), c: e.connection("slack-c"), web: e.web(e.owner)}
	a, k := e.agent(l.web, "worker")
	l.agent = a.ID
	login, err := e.svc.CreateAgentLogin(e.ctx, l.web, a.ID, core.AgentLoginRequest{Connections: []string{"slack-a", "slack-b"},
		May: map[string][]string{"slack-a": {"read"}}, Ops: []string{"slack.*"}})
	if err != nil {
		e.t.Fatal(err)
	}
	api, mcp := e.mustRefreshAt(k, login.RefreshTokens["/v1"]), e.mustRefreshAt(k, login.RefreshTokens["/mcp"])
	helper, hk := e.agent(e.mustVerify(api.AccessToken, k), "helper")
	lent := e.mustExchange(api.AccessToken, helper, hk, exch{scope: "ops:read ops:write"})
	l.token = map[string]func() (core.Principal, error){
		"api":    func() (core.Principal, error) { return e.verify(api.AccessToken, k, "/v1") },
		"mcp":    func() (core.Principal, error) { return e.verify(mcp.AccessToken, k, "/mcp") },
		"helper": func() (core.Principal, error) { return e.verify(lent.AccessToken, hk, "/v1") },
	}
	return l
}

func (l limited) limits() core.AgentLimits {
	l.t.Helper()
	got, err := l.svc.AgentLimits(l.ctx, l.web, l.agent)
	if err != nil {
		l.t.Fatal(err)
	}
	return got
}

func (l limited) set(want core.LimitsOfAgent, stepped bool) error {
	return second(l.svc.SetAgentLimits(l.ctx, l.web, l.agent, l.limits().Version, l.byID(want), stepped))
}

// byID is want with the ids of the connections that the tests write by their names.
func (l limited) byID(want core.LimitsOfAgent) core.LimitsOfAgent {
	id := func(name string) string {
		if id := map[string]string{"slack-a": l.a, "slack-b": l.b, "slack-c": l.c}[name]; id != "" {
			return id
		}
		return name
	}
	out := core.LimitsOfAgent{ReadOnly: want.ReadOnly}
	if want.Connections != nil {
		out.Connections = []string{}
	}
	for _, c := range want.Connections {
		out.Connections = append(out.Connections, id(c))
	}
	for c, may := range want.May {
		if out.May == nil {
			out.May = map[string][]string{}
		}
		out.May[id(c)] = may
	}
	return out
}

// has checks what the named tokens may do: the categories on each connection, "" for none, and whether they may change things.
func (l limited) has(when string, want map[string]string, writes bool, names ...string) {
	l.t.Helper()
	for _, name := range names {
		p, err := l.token[name]()
		if err != nil {
			l.t.Errorf("%s, %s: %v", when, name, err)
			continue
		}
		for con, cats := range want {
			var got []string
			if tokens.ConnectionAllowed(p.Constraints, core.ConnectionID(con)) {
				for _, c := range []string{"read", "write", "outward", "high_risk"} {
					if p.Constraints.LeavesOut(core.ConnectionID(con), []string{c}) == "" {
						got = append(got, c)
					}
				}
			}
			if strings.Join(got, " ") != cats {
				l.t.Errorf("%s, %s on %s: %v, want %q", when, name, con, got, cats)
			}
		}
		if slices.Contains(p.Scopes, core.ScopeOpsWrite) != writes {
			l.t.Errorf("%s, %s: scopes %v", when, name, p.Scopes)
		}
		if name != "helper" && !slices.Equal(p.Constraints.Ops, []string{"slack.*"}) {
			l.t.Errorf("%s, %s: operations %v", when, name, p.Constraints.Ops)
		}
	}
}

const every = "read write outward high_risk"

var (
	onlyRead = map[string][]string{"slack-a": {"read"}}
	both     = []string{"slack-a", "slack-b"}
)

// What a person takes from an agent is gone with its next request: on every login and for what it lent, with the same key and token and
// without a passkey. Given back, it reaches the agent alone as far as it is more than the helper was lent.
func TestTighterLimitsHoldAtOnce(t *testing.T) {
	l := setup(t).limitedAgent()
	all := []string{"api", "mcp", "helper"}
	l.has("at first", map[string]string{l.a: "read", l.b: every, l.c: ""}, true, all...)

	if err := l.set(core.LimitsOfAgent{Connections: both, May: map[string][]string{"slack-a": {"read"}, "slack-b": {"read", "write"}}}, false); err != nil {
		t.Fatal(err)
	}
	l.has("less on b", map[string]string{l.a: "read", l.b: "read write"}, true, all...)
	if err := l.set(core.LimitsOfAgent{Connections: []string{"slack-b"}, May: map[string][]string{"slack-b": {"read", "write"}}, ReadOnly: true}, false); err != nil {
		t.Fatal(err)
	}
	l.has("only reads, in b", map[string]string{l.a: "", l.b: "read write"}, false, all...)

	if err := l.set(core.LimitsOfAgent{}, true); err != nil {
		t.Fatal(err)
	}
	l.has("everything", map[string]string{l.a: every, l.b: every, l.c: every}, true, "api", "mcp")
	l.has("everything", map[string]string{l.a: "read", l.b: every, l.c: ""}, true, "helper")
	later := l.connection("later")
	l.has("a later connection", map[string]string{later: every}, true, "api", "mcp")
	l.has("a later connection", map[string]string{later: ""}, true, "helper")
}

// Whatever gives an agent more than it has needs the passkey, also when the same change takes something away. Refused, it changes nothing.
func TestLooserLimitsNeedStepUp(t *testing.T) {
	l := setup(t).limitedAgent()
	for name, want := range map[string]core.LimitsOfAgent{
		"more on a":               {Connections: both, May: map[string][]string{"slack-a": {"read", "write"}}},
		"no limit on a":           {Connections: both},
		"another connection":      {Connections: append([]string{"slack-c"}, both...), May: onlyRead},
		"one for another":         {Connections: []string{"slack-c"}, May: map[string][]string{"slack-c": {"read"}}, ReadOnly: true},
		"every connection":        {},
		"every one, only reading": {ReadOnly: true},
	} {
		before := l.limits()
		if err := l.set(want, false); code(err) != problem.StepUpRequired || l.limits().Version != before.Version {
			t.Errorf("%s: %v", name, err)
		}
		lines, err := l.svc.AgentLimitsStepUpDetails(l.ctx, l.web, l.agent, before.Version, l.byID(want))
		if err != nil || len(lines) < 2 {
			t.Errorf("%s: the person is shown %q, %v", name, lines, err)
		}
	}
	l.has("after the refusals", map[string]string{l.a: "read", l.b: every, l.c: ""}, true, "api", "mcp", "helper")

	if err := l.set(core.LimitsOfAgent{Connections: both, May: onlyRead, ReadOnly: true}, false); err != nil {
		t.Fatal(err)
	}
	if err := l.set(core.LimitsOfAgent{Connections: both, May: onlyRead}, false); code(err) != problem.StepUpRequired {
		t.Errorf("the right to change things comes back: %v", err)
	}
}

// The passkey page says before and after, and nothing of what stays as it is.
func TestTheLinesOfLooserLimits(t *testing.T) {
	l := setup(t).limitedAgent()
	got, err := l.svc.AgentLimitsStepUpDetails(l.ctx, l.web, l.agent, l.limits().Version,
		l.byID(core.LimitsOfAgent{Connections: []string{"slack-a", "slack-c"}, May: map[string][]string{"slack-a": {"read", "write"}}, ReadOnly: true}))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(got, "\n")
	for _, want := range []string{
		"Agent: worker (" + string(l.agent) + ")", "After: only reads, on every connection",
		"Before: slack-a (github, " + l.a + "), where it may only read\nAfter: slack-a (github, " + l.a + "), where it may only read, change things",
		"No longer: slack-b (", "New: slack-c (github, " + l.c + "), where it may do what you may",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%q isn't in\n%s", want, text)
		}
	}
}

// Only the agent's person changes its limits, in a session of their own, and never beyond what that session has itself.
func TestWhoMayChangeAnAgentsLimits(t *testing.T) {
	e := setup(t)
	l := e.limitedAgent()
	own, err := l.token["api"]()
	if err != nil {
		t.Fatal(err)
	}
	_, _, device := e.device("ops:read ops:write")
	version, less := l.limits().Version, l.byID(core.LimitsOfAgent{Connections: both, May: onlyRead, ReadOnly: true})
	for name, p := range map[string]core.Principal{"the agent": own, "the CLI's ordinary login": device, "somebody else": e.web(e.addUser("other", "member"))} {
		_, err := e.svc.SetAgentLimits(e.ctx, p, l.agent, version, less, true)
		if c := code(err); c != problem.InsufficientScope && c != problem.NotFound {
			t.Errorf("%s changes them: %v", name, err)
		}
		if _, err := e.svc.AgentLimits(e.ctx, p, l.agent); err == nil {
			t.Errorf("%s reads them", name)
		}
	}

	k := tokenstest.NewES256()
	top := e.mustVerify(e.topToken(k).AccessToken, k)
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, top.Family, tokens.ConstraintRequest{Connections: both, May: map[string][]string{"slack-a": {"read", "write"}}}, nil); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]core.LimitsOfAgent{
		"every connection":     {},
		"a connection of none": {Connections: []string{"slack-c"}},
		"more on a":            {Connections: both},
	} {
		if _, err := e.svc.SetAgentLimits(e.ctx, top, l.agent, version, l.byID(want), true); code(err) != problem.InvalidInput {
			t.Errorf("%s, from a login without it: %v", name, err)
		}
	}
	if _, err := e.svc.SetAgentLimits(e.ctx, top, l.agent, version, l.byID(core.LimitsOfAgent{Connections: both, May: map[string][]string{"slack-a": {"read", "write"}}}), true); err != nil {
		t.Errorf("as much as that login has: %v", err)
	}
}

// What a login may do is its scopes and its list together. So one that was narrowed in either can't give what it lacks through the other.
func TestANarrowedLoginGivesNoMoreThanItHas(t *testing.T) {
	write := map[string][]string{"slack-a": {"read", "write"}}
	bRead := map[string][]string{"slack-b": {"read"}}
	for name, c := range map[string]struct {
		has    core.LimitsOfAgent // the agent, before
		req    tokens.ConstraintRequest
		scopes []string
		want   core.LimitsOfAgent
		code   problem.Code
	}{
		"one that only reads widens a limit":         {has: core.LimitsOfAgent{Connections: both, May: onlyRead}, scopes: []string{core.ScopeOpsRead}, want: core.LimitsOfAgent{Connections: both, May: write}, code: problem.InsufficientScope},
		"one that only reads adds a connection":      {has: core.LimitsOfAgent{Connections: both, May: onlyRead}, scopes: []string{core.ScopeOpsRead}, want: core.LimitsOfAgent{Connections: []string{"slack-a", "slack-b", "slack-c"}, May: onlyRead}, code: problem.InsufficientScope},
		"one that only reads gives reading":          {has: core.LimitsOfAgent{Connections: both, ReadOnly: true}, scopes: []string{core.ScopeOpsRead, core.ScopeCatalogRead}, want: core.LimitsOfAgent{Connections: []string{"slack-a", "slack-b", "slack-c"}, ReadOnly: true}},
		"one connection, the agent has all":          {has: core.LimitsOfAgent{ReadOnly: true}, req: tokens.ConstraintRequest{Connections: []string{"slack-a"}}, want: core.LimitsOfAgent{}, code: problem.InvalidInput},
		"one connection, the agent has two":          {has: core.LimitsOfAgent{Connections: both, ReadOnly: true}, req: tokens.ConstraintRequest{Connections: []string{"slack-a"}}, want: core.LimitsOfAgent{Connections: both}, code: problem.InvalidInput},
		"one connection, and the other is only read": {has: core.LimitsOfAgent{Connections: both, May: bRead, ReadOnly: true}, req: tokens.ConstraintRequest{Connections: []string{"slack-a"}}, want: core.LimitsOfAgent{Connections: both, May: bRead}},
		"other operations than the agent's":          {has: core.LimitsOfAgent{Connections: both, ReadOnly: true}, req: tokens.ConstraintRequest{Ops: []string{"github.*"}}, want: core.LimitsOfAgent{Connections: both}, code: problem.InvalidInput},
		"other operations, and no gain":              {has: core.LimitsOfAgent{Connections: both}, req: tokens.ConstraintRequest{Ops: []string{"github.*"}}, want: core.LimitsOfAgent{Connections: both, ReadOnly: true}},
	} {
		t.Run(name, func(t *testing.T) {
			l := setup(t).limitedAgent()
			if err := l.set(c.has, true); err != nil {
				t.Fatal(err)
			}
			k := tokenstest.NewES256()
			top := l.mustVerify(l.topToken(k).AccessToken, k)
			if err := l.svc.NarrowFamily(l.ctx, l.wsp, top.Family, c.req, c.scopes); err != nil {
				t.Fatal(err)
			}
			before := l.limits()
			_, err := l.svc.SetAgentLimits(l.ctx, top, l.agent, before.Version, l.byID(c.want), true)
			if code(err) != c.code || (l.limits().Version == before.Version) != (c.code != "") {
				t.Errorf("%v, want %q", err, c.code)
			}
		})
	}
}

// The raw doors have scopes of their own. An agent that has one must not get it on another connection, or with changes, from a login without.
func TestANarrowedLoginOpensNoRawDoor(t *testing.T) {
	for _, raw := range []string{core.ScopeHTTPRaw, core.ScopeGraphQLRaw} {
		t.Run(raw, func(t *testing.T) {
			e := setup(t)
			one, two, web := e.connection("one"), e.connection("two"), e.web(e.owner)
			k := tokenstest.NewES256()
			top := e.mustVerify(e.topToken(k).AccessToken, k)
			if err := e.svc.NarrowFamily(e.ctx, e.wsp, top.Family, tokens.ConstraintRequest{}, []string{core.ScopeOpsRead, core.ScopeOpsWrite}); err != nil {
				t.Fatal(err)
			}
			login := func(name string, ops ...string) core.AgentID {
				a, _ := e.agent(web, name)
				if _, err := e.svc.CreateAgentLogin(e.ctx, web, a.ID, core.AgentLoginRequest{Connections: []string{one}, Ops: ops,
					Scopes: []string{core.ScopeOpsRead, core.ScopeOpsWrite, raw}}); err != nil {
					t.Fatal(err)
				}
				return a.ID
			}
			set := func(p core.Principal, a core.AgentID, readOnly bool, connections ...string) error {
				l, err := e.svc.AgentLimits(e.ctx, web, a)
				if err != nil {
					t.Fatal(err)
				}
				return second(e.svc.SetAgentLimits(e.ctx, p, a, l.Version, core.LimitsOfAgent{Connections: connections, ReadOnly: readOnly}, true))
			}
			a := login("raw")
			if err := set(top, a, false, one, two); code(err) != problem.InsufficientScope || !strings.Contains(err.Error(), raw+"; do it on the web") {
				t.Errorf("another connection: %v", err)
			}
			if err := set(top, a, true, one); err != nil {
				t.Errorf("taking changes away: %v", err)
			}
			if err := set(top, a, false, one); code(err) != problem.InsufficientScope || !strings.Contains(err.Error(), raw) {
				t.Errorf("changes on the one it has: %v", err)
			}
			if err := set(web, a, false, one, two); err != nil {
				t.Errorf("from a session that has it: %v", err)
			}
			if err := set(top, login("no-door", "github.*"), false, one, two); err != nil {
				t.Errorf("an agent whose operations leave the door out: %v", err)
			}
		})
	}
}

// What an agent has on a connection that its person lost can stay or shrink. More would wait there until they can use it again.
func TestNoMoreOnAConnectionThePersonLost(t *testing.T) {
	l := setup(t).limitedAgent()
	storetest.AddConnectionMember(t, l.db, string(l.wsp), l.a, string(l.addUser("other", "member")), "")
	less := map[string][]string{"slack-a": {"read"}, "slack-b": {"read"}}
	if err := l.set(core.LimitsOfAgent{Connections: both, May: less, ReadOnly: true}, false); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]core.LimitsOfAgent{
		"more":           {Connections: both, May: map[string][]string{"slack-a": {"read", "write"}, "slack-b": {"read"}}},
		"more, not yet":  {Connections: both, May: map[string][]string{"slack-a": {"read", "write"}, "slack-b": {"read"}}, ReadOnly: true},
		"no limit there": {Connections: both, May: map[string][]string{"slack-b": {"read"}}},
	} {
		if err := l.set(want, true); code(err) != problem.InvalidInput || !strings.Contains(err.Error(), l.a) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := l.set(core.LimitsOfAgent{Connections: both, May: onlyRead}, true); err != nil {
		t.Errorf("more on the other one: %v", err)
	}
}

// A working agent uses its logins all the time. That isn't a change of its limits, so a page that is open can still save.
func TestUsingAnAgentKeepsTheVersionOfItsLimits(t *testing.T) {
	e := setup(t)
	web := e.web(e.owner)
	a, k := e.agent(web, "worker")
	var logins []string
	for range 2 {
		l, err := e.svc.CreateAgentLogin(e.ctx, web, a.ID, core.AgentLoginRequest{})
		if err != nil {
			t.Fatal(err)
		}
		logins = append(logins, string(e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k).Family))
	}
	used := func(first, second time.Duration) core.AgentLimits {
		t.Helper()
		storetest.SetLastUse(t, e.db, logins[0], first, 60)
		storetest.SetLastUse(t, e.db, logins[1], second, 60)
		l, err := e.svc.AgentLimits(e.ctx, web, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	before := used(time.Hour, time.Minute)
	if got := used(time.Minute, time.Hour); got.Version != before.Version {
		t.Errorf("the other login was used last: %s, was %s", got.Version, before.Version)
	}
	if got, err := e.svc.SetAgentLimits(e.ctx, web, a.ID, before.Version, core.LimitsOfAgent{ReadOnly: true}, false); err != nil || got.Version == before.Version {
		t.Errorf("a change: %v, still %s", err, got.Version)
	}
}

// Two windows don't overwrite each other, and a request that can't be meant is refused.
func TestAnAgentsLimitsAreReplacedAsAWhole(t *testing.T) {
	l := setup(t).limitedAgent()
	old := l.limits().Version
	if err := l.set(core.LimitsOfAgent{Connections: both, May: onlyRead, ReadOnly: true}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := l.svc.SetAgentLimits(l.ctx, l.web, l.agent, old, l.byID(core.LimitsOfAgent{Connections: both, May: onlyRead}), true); code(err) != problem.Conflict {
		t.Errorf("against limits that changed: %v", err)
	}
	if _, err := l.svc.SetAgentLimits(l.ctx, l.web, l.agent, "", l.byID(core.LimitsOfAgent{Connections: both, May: onlyRead}), true); code(err) != problem.InvalidInput {
		t.Errorf("without saying against which: %v", err)
	}
	for name, want := range map[string]core.LimitsOfAgent{
		"no connection":           {Connections: []string{}},
		"an unknown one":          {Connections: []string{"con_zzzzzzzzzzzzzzzzzzzzzzzzzz"}},
		"a limit without a list":  {May: onlyRead},
		"a limit for another one": {Connections: []string{"slack-b"}, May: onlyRead},
		"writing without reading": {Connections: both, May: map[string][]string{"slack-a": {"write"}}},
		"an unknown kind":         {Connections: both, May: map[string][]string{"slack-a": {"read", "fly"}}},
	} {
		if err := l.set(want, true); code(err) != problem.InvalidInput {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A name could lead to another connection once the person has confirmed the change, so none is taken, and none is shown to them.
	for name, want := range map[string]core.LimitsOfAgent{
		"a connection by its name": {Connections: []string{l.a, "slack-b"}},
		"a limit by a name":        {Connections: []string{l.a, l.b}, May: onlyRead},
	} {
		version := l.limits().Version
		if _, err := l.svc.SetAgentLimits(l.ctx, l.web, l.agent, version, want, true); code(err) != problem.InvalidInput || l.limits().Version != version {
			t.Errorf("%s: %v", name, err)
		}
		if lines, err := l.svc.AgentLimitsStepUpDetails(l.ctx, l.web, l.agent, version, want); code(err) != problem.InvalidInput {
			t.Errorf("%s: the person is shown %q, %v", name, lines, err)
		}
	}
	// A connection that the person lost stays in the list by its id, so that the rest can still be changed.
	storetest.RemoveConnection(t, l.db, l.a)
	if err := l.set(core.LimitsOfAgent{Connections: []string{l.a, l.b}, May: map[string][]string{l.a: {"read"}, l.b: {"read"}}, ReadOnly: true}, false); err != nil {
		t.Errorf("beside a removed connection: %v", err)
	}
}

// An agent with two logins that differ shows what both may do together. Giving both the same is more for one of them.
func TestLoginsThatDiffer(t *testing.T) {
	l := setup(t).limitedAgent()
	if _, err := l.svc.CreateAgentLogin(l.ctx, l.web, l.agent, core.AgentLoginRequest{Connections: []string{"slack-c"}, Scopes: []string{core.ScopeOpsRead}}); err != nil {
		t.Fatal(err)
	}
	got := l.limits()
	if want := slices.Sorted(slices.Values([]string{l.a, l.b, l.c})); !got.Differ || got.ReadOnly || !slices.Equal(got.Connections, want) ||
		!sameRights(got.May, map[string][]string{l.a: {"read"}}) {
		t.Errorf("together: %+v", got)
	}
	if err := l.set(got.LimitsOfAgent, false); code(err) != problem.StepUpRequired {
		t.Errorf("the same for both: %v", err)
	}
	if err := l.set(got.LimitsOfAgent, true); err != nil || l.limits().Differ {
		t.Errorf("with the passkey: %v, %+v", err, l.limits())
	}
}

// What was lent to an agent has limits of its lender's, so there is nothing of its own to change.
func TestALentLoginHasNoLimitsToChange(t *testing.T) {
	e := setup(t)
	dev, _, p := e.device("ops:read ops:write")
	a, k := e.agent(p, "lent")
	e.mustExchange(dev.AccessToken, a, k, exch{scope: "ops:read"})
	if _, err := e.svc.AgentLimits(e.ctx, e.web(e.owner), a.ID); code(err) != problem.Conflict {
		t.Errorf("limits of a lent login: %v", err)
	}
}

// Of a login that follows a bundle the change is shown with what is in the bundle, and it never ends the following: taking and giving the
// right to change things leaves it, and anything else is refused.
func TestLimitsOfALoginThatFollowsABundle(t *testing.T) {
	e := setup(t)
	own, in, later := e.connection("own"), e.connection("in"), e.connection("later")
	web := e.web(e.owner)
	b := e.bundle(web, "work", in)
	tok, k, p := e.follower("worker", core.AgentLoginRequest{Connections: []string{own}, May: map[string][]string{own: {"read"}},
		Follow: []core.FollowBundle{{Bundle: b.ID, Version: b.Version}}})
	agent := core.AgentID(p.ID)
	now := func() core.AgentLimits {
		t.Helper()
		l, err := e.svc.AgentLimits(e.ctx, web, agent)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	got, both := now(), slices.Sorted(slices.Values([]string{own, in}))
	if !slices.Equal(got.Connections, both) || !sameRights(got.May, map[string][]string{own: {"read"}}) || len(got.Follows) != 1 || got.Follows[0].ID != b.ID {
		t.Fatalf("shown: %+v", got)
	}
	for name, want := range map[string]core.LimitsOfAgent{
		"one more":         {Connections: append([]string{later}, both...), May: got.May},
		"another instead":  {Connections: []string{own, later}, May: got.May},
		"only in a bundle": {Connections: both, May: map[string][]string{own: {"read"}, in: {"read"}}},
		"no limit":         {Connections: both},
		"every connection": {},
	} {
		if _, err := e.svc.SetAgentLimits(e.ctx, web, agent, got.Version, want, true); code(err) != problem.Conflict || !strings.Contains(err.Error(), "remove this one") {
			t.Errorf("%s: %v", name, err)
		}
	}
	set := func(readOnly, stepped bool) error {
		l := now()
		return second(e.svc.SetAgentLimits(e.ctx, web, agent, l.Version, core.LimitsOfAgent{Connections: l.Connections, May: l.May, ReadOnly: readOnly}, stepped))
	}
	if err := set(true, false); err != nil {
		t.Fatal(err)
	}
	if p := e.mustVerify(tok.AccessToken, k); slices.Contains(p.Scopes, core.ScopeOpsWrite) {
		t.Errorf("it still changes things: %v", p.Scopes)
	}
	if err := set(false, false); code(err) != problem.StepUpRequired {
		t.Errorf("the right comes back: %v", err)
	}
	if err := set(false, true); err != nil {
		t.Fatal(err)
	}
	old := now()
	e.confirmed(web, b, in, later)
	e.reaches("after both changes", tok, k, own, in, later)
	if p := e.mustVerify(tok.AccessToken, k); !slices.Equal(p.Constraints.May[own], []string{"read"}) {
		t.Errorf("its own limit: %v", p.Constraints.May)
	}
	if _, err := e.svc.SetAgentLimits(e.ctx, web, agent, old.Version, core.LimitsOfAgent{Connections: old.Connections, May: old.May, ReadOnly: true}, false); code(err) != problem.Conflict ||
		strings.Contains(err.Error(), "follows") {
		t.Errorf("from before the bundle changed: %v", err)
	}
	// With its bundle deleted and nothing of its own it reaches nothing. Shown as no list, that would read as everything.
	gone := e.bundle(web, "gone", in)
	_, _, q := e.follower("idle", followed(gone))
	if err := e.svc.DeleteBundle(e.ctx, web, gone.ID, e.shown(web, gone.ID)); err != nil {
		t.Fatal(err)
	}
	if l, err := e.svc.AgentLimits(e.ctx, web, core.AgentID(q.ID)); err != nil || l.Connections == nil || len(l.Connections) != 0 {
		t.Errorf("one that reaches nothing: %+v, %v", l, err)
	}
}

// What is taken from a login that follows a bundle is taken from it alone and stays away, while later additions still reach it. A limit on a
// connection of its own can be narrowed the same way.
func TestALoginThatFollowsABundleLosesConnectionsAndGoesOnFollowing(t *testing.T) {
	e := setup(t)
	own, in, two, later := e.connection("own"), e.connection("in"), e.connection("two"), e.connection("later")
	web := e.web(e.owner)
	b := e.bundle(web, "work", in, two)
	tok, k, p := e.follower("worker", core.AgentLoginRequest{Connections: []string{own}, Follow: []core.FollowBundle{{Bundle: b.ID, Version: b.Version}}})
	other, otherKey, _ := e.follower("other", followed(b))
	set := func(readOnly bool, may map[string][]string, connections ...string) {
		t.Helper()
		l, err := e.svc.AgentLimits(e.ctx, web, core.AgentID(p.ID))
		if err != nil {
			t.Fatal(err)
		}
		got, err := e.svc.SetAgentLimits(e.ctx, web, core.AgentID(p.ID), l.Version, core.LimitsOfAgent{Connections: connections, May: may, ReadOnly: readOnly}, false)
		if err != nil || len(got.Follows) != 1 || got.Connections == nil {
			t.Fatalf("%v: %+v, %v", connections, got, err)
		}
	}
	set(false, map[string][]string{own: {"read"}}, own, two)
	e.reaches("without one of the bundle's", tok, k, own, two)
	if p := e.mustVerify(tok.AccessToken, k); !slices.Equal(p.Constraints.May[own], []string{"read"}) {
		t.Errorf("its own one, limited: %v", p.Constraints.May)
	}
	e.reaches("the other login", other, otherKey, in, two)
	b = e.confirmed(web, b, two)
	b = e.confirmed(web, b, in, two, later)
	e.reaches("after the bundle lost it and got it back, with another", tok, k, own, two, later)
	set(true, nil, []string{}...)
	e.reaches("with all of them taken", tok, k, core.NoConnection)
}

// A login whose last bundle is deleted is still stored as one that follows. Taken for a fixed one, it lost what it had while its person
// confirmed that it gets everything.
func TestAFollowerWhoseBundleIsGoneStaysOne(t *testing.T) {
	e := setup(t)
	own, in, other := e.connection("own"), e.connection("in"), e.connection("other")
	web := e.web(e.owner)
	b := e.bundle(web, "work", in)
	tok, k, p := e.follower("worker", core.AgentLoginRequest{Connections: []string{own}, Follow: []core.FollowBundle{{Bundle: b.ID, Version: b.Version}}})
	if err := e.svc.DeleteBundle(e.ctx, web, b.ID, e.shown(web, b.ID)); err != nil {
		t.Fatal(err)
	}
	agent := core.AgentID(p.ID)
	stays := func(when string) core.AgentLimits {
		t.Helper()
		if reach, list := storetest.StoredReach(t, e.db, string(p.Family)); reach != core.ReachBundles || list != `["`+own+`"]` {
			t.Errorf("%s: %s %s is stored", when, reach, list)
		}
		e.reaches(when, tok, k, own)
		l, err := e.svc.AgentLimits(e.ctx, web, agent)
		if err != nil || !l.Following || len(l.Follows) != 0 || !slices.Equal(l.Connections, []string{own}) {
			t.Errorf("%s: %+v, %v", when, l, err)
		}
		return l
	}
	now := stays("without its bundle")
	for name, connections := range map[string][]string{"every connection": nil, "one more": {own, other}} {
		want := core.LimitsOfAgent{Connections: connections}
		if _, err := e.svc.SetAgentLimits(e.ctx, web, agent, now.Version, want, true); code(err) != problem.Conflict {
			t.Errorf("%s: %v", name, err)
		}
		if lines, err := e.svc.AgentLimitsStepUpDetails(e.ctx, web, agent, now.Version, want); code(err) != problem.Conflict {
			t.Errorf("%s: the person is shown %q, %v", name, lines, err)
		}
		stays(name)
	}
	for _, readOnly := range []bool{true, false} {
		if _, err := e.svc.SetAgentLimits(e.ctx, web, agent, now.Version, core.LimitsOfAgent{Connections: now.Connections, ReadOnly: readOnly}, !readOnly); err != nil {
			t.Fatal(err)
		}
		now = stays(fmt.Sprintf("only reading: %v", readOnly))
	}
}

// Beside a login that follows, one may reach everything. A list then takes from both and gives neither anything, so it needs no passkey.
func TestAListForOneLoginForAllAndOneThatFollows(t *testing.T) {
	e := setup(t)
	in, out, later := e.connection("in"), e.connection("out"), e.connection("later")
	web := e.web(e.owner)
	b := e.bundle(web, "work", in, out)
	tok, k, p := e.follower("worker", followed(b))
	agent := core.AgentID(p.ID)
	all, err := e.svc.CreateAgentLogin(e.ctx, web, agent, core.AgentLoginRequest{})
	if err != nil {
		t.Fatal(err)
	}
	wide := e.mustRefreshAt(k, all.RefreshTokens["/v1"])
	now, err := e.svc.AgentLimits(e.ctx, web, agent)
	if err != nil || now.Connections != nil || !now.Following {
		t.Fatalf("together: %+v, %v", now, err)
	}
	if _, err := e.svc.SetAgentLimits(e.ctx, web, agent, now.Version, core.LimitsOfAgent{Connections: []string{in}, ReadOnly: true}, false); err != nil {
		t.Fatal(err)
	}
	e.reaches("the follower", tok, k, in)
	e.reaches("the other", wide, k, in)
	wideFamily := e.mustVerify(wide.AccessToken, k).Family
	if reach, list := storetest.StoredReach(t, e.db, string(p.Family)); reach != core.ReachBundles || list != "[]" {
		t.Errorf("the follower is stored as %s %s", reach, list)
	}
	if reach, list := storetest.StoredReach(t, e.db, string(wideFamily)); reach != core.ReachFixed || list != `["`+in+`"]` {
		t.Errorf("the other is stored as %s %s", reach, list)
	}
	e.confirmed(web, b, in, out, later)
	e.reaches("the follower, after the bundle got another", tok, k, in, later)
	e.reaches("the other, after the bundle got another", wide, k, in)
}

// Together, a login that only reads and one that may change things may change things. Sending that back with a shorter list only takes:
// the one that reads goes on only reading, and no passkey is asked for.
func TestAListBesideAFollowerGivesNoLoginTheRightToChangeThings(t *testing.T) {
	e := setup(t)
	in, out := e.connection("in"), e.connection("out")
	web := e.web(e.owner)
	tok, k, p := e.follower("worker", followed(e.bundle(web, "work", in, out)))
	agent := core.AgentID(p.ID)
	reads, err := e.svc.CreateAgentLogin(e.ctx, web, agent, core.AgentLoginRequest{Scopes: []string{core.ScopeOpsRead}})
	if err != nil {
		t.Fatal(err)
	}
	reader := e.mustRefreshAt(k, reads.RefreshTokens["/v1"])
	writes := func(when string, follower bool) {
		t.Helper()
		if got := e.mustVerify(tok.AccessToken, k).Scopes; slices.Contains(got, core.ScopeOpsWrite) != follower {
			t.Errorf("%s, the follower: %v", when, got)
		}
		if got := e.mustVerify(reader.AccessToken, k).Scopes; slices.Contains(got, core.ScopeOpsWrite) {
			t.Errorf("%s, the login that only reads: %v", when, got)
		}
	}
	set := func(readOnly bool, connections ...string) error {
		t.Helper()
		now, err := e.svc.AgentLimits(e.ctx, web, agent)
		if err != nil {
			t.Fatal(err)
		}
		got, err := e.svc.SetAgentLimits(e.ctx, web, agent, now.Version, core.LimitsOfAgent{Connections: connections, ReadOnly: readOnly}, false)
		if err == nil && readOnly == now.ReadOnly && connections == nil && got.Version != now.Version {
			t.Error("what was shown, sent back, changed something")
		}
		return err
	}
	if err := set(false); err != nil {
		t.Errorf("nothing changed: %v", err)
	}
	if err := set(false, in); err != nil {
		t.Errorf("a shorter list: %v", err)
	}
	e.reaches("the follower", tok, k, in)
	e.reaches("the login that only reads", reader, k, in)
	writes("after a shorter list", true)
	if err := set(true, in); err != nil {
		t.Errorf("only reading: %v", err)
	}
	writes("after the right was taken", false)
	if err := set(false, in); code(err) != problem.StepUpRequired {
		t.Errorf("the right comes back, which is more: %v", err)
	}
}

// Giving back the right to change things counts on every connection, so the person reads each and not a number.
func TestTheRightToChangeThingsNamesEachConnection(t *testing.T) {
	l := setup(t).limitedAgent()
	if err := l.set(core.LimitsOfAgent{Connections: both, May: onlyRead, ReadOnly: true}, false); err != nil {
		t.Fatal(err)
	}
	got, err := l.svc.AgentLimitsStepUpDetails(l.ctx, l.web, l.agent, l.limits().Version, l.byID(core.LimitsOfAgent{Connections: both, May: onlyRead}))
	text := strings.Join(got, "\n")
	if err != nil || !strings.Contains(text, "Again: slack-a (github, "+l.a+"), where it may only read") ||
		!strings.Contains(text, "Again: slack-b (github, "+l.b+"), where it may do what you may") || strings.Contains(text, "As before") {
		t.Errorf("%v\n%s", err, text)
	}
}

// A limit that names every kind there is today still keeps out one that is added later, so taking it off is more.
func TestALimitOfEveryKindIsALimit(t *testing.T) {
	l := setup(t).limitedAgent()
	four := map[string][]string{"slack-a": {"read"}, "slack-b": strings.Fields(every)}
	if err := l.set(core.LimitsOfAgent{Connections: both, May: four}, false); err != nil {
		t.Fatal(err)
	}
	if err := l.set(core.LimitsOfAgent{Connections: both, May: onlyRead}, false); code(err) != problem.StepUpRequired {
		t.Errorf("the limit goes: %v", err)
	}
}

// "Made from a bundle" holds only until its connections are chosen anew.
func TestAChangedListIsNoLongerTheBundles(t *testing.T) {
	e := setup(t)
	con, web := e.connection("slack"), e.web(e.owner)
	b := e.bundle(web, "work", con)
	a, err := e.svc.CreateAgent(e.ctx, web, "worker", tokenstest.NewES256().JKT(), b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateAgentLogin(e.ctx, web, a.ID, core.AgentLoginRequest{Connections: []string{con}}); err != nil {
		t.Fatal(err)
	}
	for i, want := range []core.LimitsOfAgent{{Connections: []string{con}, ReadOnly: true}, {Connections: []string{con}, May: map[string][]string{con: {"read"}}, ReadOnly: true}} {
		l, err := e.svc.AgentLimits(e.ctx, web, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.SetAgentLimits(e.ctx, web, a.ID, l.Version, want, false); err != nil {
			t.Fatal(err)
		}
		if got := len(e.signedInAs(web, "worker").Bundles); got != 1-i {
			t.Errorf("change %d: made from %d bundles", i, got)
		}
	}
}
