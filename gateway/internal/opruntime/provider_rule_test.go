package opruntime_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/reach"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

var ruleStart = time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)

// ruleManifest is a connector's without operations.
func ruleManifest() manifest.Manifest {
	return manifest.Manifest{ID: "demo", Version: "1.0.0", Contract: manifest.ContractVersion,
		Auth:  manifest.Auth{Variants: []manifest.AuthVariant{{ID: "token", Kind: "bearer"}}},
		Fence: map[string][]string{"default": {"https://api.demo.example/", "https://mcp.demo.example/docs"}},
		MCP:   manifest.MCPServers{{ID: "docs", URL: "https://mcp.demo.example/docs"}},
		ProviderRules: []manifest.ProviderRule{{Use: grant.UseAgent, Way: manifest.WayTool, From: ruleStart.Format(time.RFC3339),
			Provider: "Demo", URL: "https://demo.example/terms"}}}
}

// ruleEnv is a connector whose service lets agents in by its tools only from ruleStart on. demo.page.get has both ways,
// demo.page.drop the API alone.
func ruleEnv(t *testing.T, clock core.Clock) *capEnv { return ruleEnvWith(t, clock, nil) }

func ruleEnvWith(t *testing.T, clock core.Clock, edit func(*manifest.Manifest), alter ...func(*opruntime.Config)) *capEnv {
	byAPI := func(ctx kit.Ctx, method string, in toolIn) (out toolOut, err error) {
		return out, ctx.Do(&kit.Request{Method: method, PathTemplate: "/pages/{title}", PathParams: map[string]string{"title": in.Title}}, &out)
	}
	c := kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{
		kit.Op[toolIn, toolOut]{ID: "demo.page.get", Version: 1, Title: "Get", Summary: "Get {title}",
			Run: func(ctx kit.Ctx, in toolIn) (out toolOut, err error) {
				if kit.ByTool(ctx) {
					return out, kit.CallTool(ctx, "docs/get", map[string]any{"name": in.Title}, &out)
				}
				return byAPI(ctx, "GET", in)
			}},
		kit.Op[pagesIn, kit.Page[toolOut]]{ID: "demo.page.list", Version: 1, Title: "List", Summary: "List",
			Run: func(ctx kit.Ctx, in pagesIn) (out kit.Page[toolOut], err error) {
				var page toolOut
				if kit.ByTool(ctx) {
					err = kit.CallTool(ctx, "docs/get", map[string]any{"name": in.Cursor}, &page)
				} else {
					err = ctx.Do(&kit.Request{Method: "GET", PathTemplate: "/pages"}, &page)
				}
				return kit.Page[toolOut]{Items: []toolOut{page}, Next: "2"}, err
			}},
		kit.Op[toolIn, toolOut]{ID: "demo.page.drop", Version: 1, Title: "Drop", Summary: "Drop {title}",
			Run:     func(ctx kit.Ctx, in toolIn) (toolOut, error) { return byAPI(ctx, "DELETE", in) },
			Preview: func(_ kit.Ctx, in toolIn) (kit.Preview, error) { return kit.Preview{Text: in.Title}, nil }},
	}}
	m := ruleManifest()
	m.Ops = []manifest.Op{
		{ID: "demo.page.get", Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{}, Routes: []manifest.Route{
			{Method: "GET", Path: "/pages/{title}"}, {Tool: &manifest.ToolRoute{Name: "docs/get"}}}},
		{ID: "demo.page.list", Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{}, Routes: []manifest.Route{
			{Method: "GET", Path: "/pages"}, {Tool: &manifest.ToolRoute{Name: "docs/get"}}}},
		{ID: "demo.page.drop", Version: 1, Kind: manifest.KindWrite, Risk: 2, Effects: []string{}, Wire: manifest.WireSingle,
			Idempotency: manifest.IdempotencyAtMostOnce, Routes: []manifest.Route{{Method: "DELETE", Path: "/pages/{title}"}}},
	}
	if edit != nil {
		edit(&m)
	}
	e := newCapEnv(t, c, m, func(string, string) string { return `{"id":"api"}` },
		append([]func(*opruntime.Config){func(cfg *opruntime.Config) { cfg.Clock = clock }}, alter...)...)
	byHTTP := e.router.Func
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		if req.Exec.GetMcp() == nil {
			return byHTTP(req)
		}
		r := toolResult(`{"result":{"structuredContent":{"id":"tool"}}}`)
		r.ExecId = req.Exec.GetExecId()
		return core.ExecResult{Result: r}, nil
	}
	return e
}

type pagesIn struct{ kit.PageInput }

func withoutAgent(p core.Principal) core.Principal {
	p.WithoutAgent = true
	return p
}

// The way of an operation that has both is chosen by who calls and when, and the result says which it was.
func TestProviderRuleChoosesTheWay(t *testing.T) {
	was := principal
	t.Cleanup(func() { principal = was })
	for name, c := range map[string]struct {
		p    core.Principal
		at   time.Time
		way  string
		want string
	}{
		"an agent, before": {was, ruleStart.Add(-time.Second), manifest.WayAPI, `{"id":"api"}`},
		"an agent, after":  {was, ruleStart, manifest.WayTool, `{"id":"tool"}`},
		"without an agent": {withoutAgent(was), ruleStart, manifest.WayAPI, `{"id":"api"}`},
	} {
		principal = c.p
		e := ruleEnv(t, testkit.NewClock(c.at))
		res, err := e.run(t, "demo.page.get", `{"title":"a"}`, core.OutcomeAllow)
		if err != nil || string(res.Output) != c.want || res.Way != c.way || e.sent() != 1 {
			t.Errorf("%s: %s by %q, %d sent, %v", name, res.Output, res.Way, e.sent(), err)
		}
	}
}

// A read that began by the API before the rule can't go on by the tool after it: the refusal says to begin again, and nothing
// is sent.
func TestReadThatTheRuleInterrupts(t *testing.T) {
	clock := testkit.NewClock(ruleStart.Add(-time.Minute))
	e := ruleEnv(t, clock)
	page := func(input string) (string, error) {
		res, err := e.run(t, "demo.page.list", input, core.OutcomeAllow)
		var p struct{ Next string }
		_ = json.Unmarshal(res.Output, &p)
		return `{"cursor":"` + p.Next + `"}`, err
	}
	next, err := page(`{}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := page(next); err != nil || e.sent() != 2 {
		t.Fatalf("before the rule: %v, %d sent", err, e.sent())
	}
	clock.Advance(time.Minute)
	var ke *kelso.Error
	if _, err := page(next); !errors.As(err, &ke) || ke.Code != problem.CursorInvalid || !strings.Contains(ke.Detail, "begin the read again") || e.sent() != 2 {
		t.Errorf("after it: %v, %d sent", err, e.sent())
	}
	if next, err = page(`{}`); err != nil {
		t.Fatal(err)
	}
	if _, err := page(next); err != nil || e.sent() != 4 {
		t.Errorf("begun again: %v, %d sent", err, e.sent())
	}
}

// A call the rule leaves no way is refused at every step, so nobody is asked to approve it, and the refusal names the
// provider. It tells an app how to state its use, and never an agent.
func TestProviderRuleRefuses(t *testing.T) {
	ctx, clock := context.Background(), testkit.NewClock(ruleStart)
	e := ruleEnv(t, clock)
	in := json.RawMessage(`{"title":"a"}`)
	def, op, err := e.cat.Resolve(ctx, principal, e.conn, "demo.page.drop", 0)
	if err != nil {
		t.Fatal(err)
	}
	agent := principal
	agent.Chain.IDs = append(agent.Chain.IDs[:1:1], core.PrincipalID(ids.New(ids.PrefixAgent)))
	managed := principal // nobody can state the use of an app that manages workspaces
	managed.Ceiling = &core.AppCeiling{}
	steps := map[string]func(p core.Principal) error{
		"describe": func(p core.Principal) error { _, _, err := e.rt.Describe(ctx, p, def, op, in); return err },
		"preview":  func(p core.Principal) error { _, err := e.rt.Preview(ctx, p, def, op, in); return err },
		"plan":     func(p core.Principal) error { _, err := e.rt.Plan(ctx, p, def, op, in); return err },
		"raw": func(p core.Principal) error {
			_, _, err := e.rt.ClassifyRaw(ctx, p, "con_c", core.TierHTTP, reach.Input{Method: "GET", Path: "/pages/a"}, nil)
			return err
		},
	}
	for name, step := range steps {
		for _, c := range []struct {
			p      core.Principal
			states bool
		}{{principal, true}, {agent, false}, {managed, false}} {
			var ke *kelso.Error
			if err := step(c.p); !errors.As(err, &ke) || ke.Code != problem.ProviderRule {
				t.Errorf("%s: %v", name, err)
				continue
			}
			if !strings.Contains(ke.Detail, "This is Demo's rule (https://demo.example/terms)") || !strings.Contains(ke.Detail, "2027-02-01") ||
				strings.Contains(ke.Detail, "can state that in kelso") != c.states {
				t.Errorf("%s: %q", name, ke.Detail)
			}
		}
		if err := step(withoutAgent(principal)); kelso.CodeOf(err) == problem.ProviderRule {
			t.Errorf("%s without an agent: %v", name, err)
		}
	}
	if e.sent() != 0 {
		t.Errorf("%d sent", e.sent())
	}
}

// A call that was described, and so perhaps approved, before the rule began isn't sent after it.
func TestProviderRuleBeginsWhileACallWaits(t *testing.T) {
	ctx, clock := context.Background(), testkit.NewClock(ruleStart.Add(-time.Minute))
	e := ruleEnv(t, clock)
	in := json.RawMessage(`{"title":"a"}`)
	def, op, err := e.cat.Resolve(ctx, principal, e.conn, "demo.page.drop", 0)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := e.rt.Describe(ctx, principal, def, op, in)
	if err != nil {
		t.Fatal(err)
	}
	clock.Set(ruleStart)
	_, err = e.rt.Run(ctx, core.RunRequest{Call: "call_1", Descriptor: d, Decision: core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}},
		Def: def, Op: op, Input: in, DH: [32]byte{1}})
	if kelso.CodeOf(err) != problem.ProviderRule || e.sent() != 0 {
		t.Errorf("%v, %d sent", err, e.sent())
	}
}

// A broker whose manifest knows the rule before the gateway's does refuses the call. The caller learns whose rule it is and that
// nothing was sent, also from a broker that doesn't name it, and the log names no way. Only the broker's signature proves that.
func TestProviderRuleOfTheBroker(t *testing.T) {
	const rule = "Demo doesn't let AI agents use its API since 2027-02-01, only its MCP server. This is Demo's rule (https://demo.example/terms), not a setting of kelso"
	for name, c := range map[string]struct {
		detail, want, way string
		signed            bool
	}{
		"named":     {rule, "Nothing was sent: " + rule, "", true},
		"not named": {"", "the service's own terms", "", true},
		"unsigned":  {rule, rule, manifest.WayAPI, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := ruleEnv(t, testkit.NewClock(ruleStart.Add(-time.Hour)))
			e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				res := &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
					Refusal: grant.RefusalProviderRule, RefusalDetail: c.detail}
				if c.signed {
					g, err := grant.Verify(req.Exec.GetGrant(), grant.Keyset{V: 1, Wsp: "wsp_t",
						Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.pub}}})
					if err != nil {
						return core.ExecResult{}, err
					}
					now := uint64(ruleStart.UnixMilli())
					if res.Receipt, err = grant.SignReceipt(context.Background(), signer{g.Aud, e.bpriv}, grant.Receipt{V: grant.ReceiptV1,
						Brk: g.Aud, Gid: g.Gid, Call: g.Call, RH: g.Act.RH, Out: "refused", Ref: res.Refusal, RespD: make([]byte, 32), T0: now, T1: now}); err != nil {
						return core.ExecResult{}, err
					}
				}
				return core.ExecResult{Result: res}, nil
			}
			res, err := e.run(t, "demo.page.drop", `{"title":"a"}`, core.OutcomeAllow)
			var ke *kelso.Error
			if !errors.As(err, &ke) || ke.Code != problem.ProviderRule || !strings.HasPrefix(ke.Detail, "Nothing was sent: ") || !strings.Contains(ke.Detail, c.want) {
				t.Errorf("%v", err)
			}
			if res.Way != c.way {
				t.Errorf("way %q", res.Way)
			}
		})
	}
}

type sensitive struct {
	holds bool
	err   error
}

func (s sensitive) HoldsSensitive(_ context.Context, _ core.WorkspaceID, con core.ConnectionRef, _ bool) (bool, error) {
	if con.ID == "" {
		return false, errors.New("no connection")
	}
	return s.holds, s.err
}

// Operation code learns whether the filter holds text back, for itself and for a read that another operation declares. When
// nobody can say, it does.
func TestHoldsBack(t *testing.T) {
	for name, c := range map[string]struct {
		text opruntime.SensitiveText
		want string
	}{
		"held back": {sensitive{holds: true}, "[true true]"}, "let through": {sensitive{}, "[false false]"},
		"no answer": {sensitive{err: errors.New("down")}, "[true true]"}, "nobody to ask": {nil, "[true true]"},
	} {
		var got []bool
		get := kit.Op[toolIn, toolOut]{ID: "demo.page.get", Version: 1, Title: "Get", Summary: "Get {title}",
			Run: func(ctx kit.Ctx, in toolIn) (out toolOut, err error) {
				got = append(got, kit.HoldsBack(ctx))
				return out, ctx.Do(&kit.Request{Method: "GET", PathTemplate: "/pages/{title}", PathParams: map[string]string{"title": in.Title}}, &out)
			}}
		set := kit.Op[toolIn, toolOut]{ID: "demo.page.set", Version: 1, Title: "Set", Summary: "Set {title}",
			Preview: func(_ kit.Ctx, in toolIn) (kit.Preview, error) { return kit.Preview{Text: in.Title}, nil },
			Run: func(ctx kit.Ctx, in toolIn) (out toolOut, err error) {
				got = append(got, kit.HoldsBack(ctx))
				if err := kit.ReadOp(ctx, "demo.page.get", in, &out); err != nil {
					return out, err
				}
				return out, ctx.Do(&kit.Request{Method: "PUT", PathTemplate: "/pages/{title}", PathParams: map[string]string{"title": in.Title}}, nil)
			}}
		m := ruleManifest()
		m.Ops = []manifest.Op{
			{ID: "demo.page.get", Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{}, Routes: []manifest.Route{{Method: "GET", Path: "/pages/{title}"}}},
			{ID: "demo.page.set", Version: 1, Kind: manifest.KindWrite, Risk: 2, Effects: []string{}, Wire: manifest.WireSingle, Reads: []string{"demo.page.get"},
				Idempotency: manifest.IdempotencyAtMostOnce, Routes: []manifest.Route{{Method: "PUT", Path: "/pages/{title}"}}},
		}
		e := newCapEnv(t, kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{get, set}}, m, func(string, string) string { return `{"id":"api"}` },
			func(cfg *opruntime.Config) {
				cfg.Clock, cfg.Audit, cfg.Sensitive = testkit.NewClock(ruleStart.Add(-1)), (&auditSink{}).append, c.text
			})
		if _, err := e.run(t, "demo.page.set", `{"title":"a"}`, core.OutcomeAllow); err != nil || fmt.Sprint(got) != c.want {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}

// What is kept of an answer counts as the API's as soon as one request went there, of the run's own or of a read it declares and
// whichever came last. Else an agent would get what the API gave as if a tool had.
func TestAnAnswerThatCameBothWaysCountsAsTheAPIs(t *testing.T) {
	send := func(ctx kit.Ctx, method string, in toolIn) error {
		return ctx.Do(&kit.Request{Method: method, PathTemplate: "/pages/{title}", PathParams: map[string]string{"title": in.Title}}, nil)
	}
	api := func(ctx kit.Ctx, in toolIn) error { return send(ctx, "PUT", in) }
	tool := func(ctx kit.Ctx, in toolIn) error {
		return kit.CallTool(ctx, "docs/get", map[string]any{"name": in.Title}, nil)
	}
	read := func(ctx kit.Ctx, in toolIn) error { return kit.ReadOp(ctx, "demo.page.get", in, nil) }
	both := []string{"default", manifest.MCPSignIn} // whoever agreed to either sign-in has a say in what came by both
	for name, c := range map[string]struct {
		steps     []func(kit.Ctx, toolIn) error
		readsTool bool
		way, kept string
		slots     []string
	}{
		"the API, then a tool":      {[]func(kit.Ctx, toolIn) error{api, tool}, false, manifest.WayTool, manifest.WayAPI, both},
		"a tool, then the API":      {[]func(kit.Ctx, toolIn) error{tool, api}, false, manifest.WayAPI, manifest.WayAPI, both},
		"tools":                     {[]func(kit.Ctx, toolIn) error{tool, tool}, false, manifest.WayTool, manifest.WayTool, both[1:]},
		"a read by the API, a tool": {[]func(kit.Ctx, toolIn) error{read, tool}, false, manifest.WayTool, manifest.WayAPI, both},
		"a read by a tool, a tool":  {[]func(kit.Ctx, toolIn) error{read, tool}, true, manifest.WayTool, manifest.WayTool, both[1:]},
		"a read by a tool alone":    {[]func(kit.Ctx, toolIn) error{read}, true, "", manifest.WayTool, both[1:]},
	} {
		t.Run(name, func(t *testing.T) {
			conn := kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{
				kit.Op[toolIn, toolOut]{ID: "demo.page.get", Version: 1, Title: "Get", Summary: "Get {title}",
					Run: func(ctx kit.Ctx, in toolIn) (toolOut, error) {
						if c.readsTool {
							return toolOut{}, tool(ctx, in)
						}
						return toolOut{}, send(ctx, "GET", in)
					}},
				kit.Op[toolIn, toolOut]{ID: "demo.page.sum", Version: 1, Title: "Sum", Summary: "Sum {title}",
					Run: func(ctx kit.Ctx, in toolIn) (toolOut, error) {
						for _, step := range c.steps {
							if err := step(ctx, in); err != nil {
								return toolOut{}, err
							}
						}
						return toolOut{ID: "a"}, nil
					},
					Preview: func(_ kit.Ctx, in toolIn) (kit.Preview, error) { return kit.Preview{Text: in.Title}, nil }},
			}}
			m := ruleManifest()
			m.Fence[manifest.MCPSignIn] = []string{"https://mcp.demo.example/docs"}
			by := func(method string) []manifest.Route {
				return []manifest.Route{{Method: method, Path: "/pages/{title}"}, {Tool: &manifest.ToolRoute{Name: "docs/get", Hints: map[string]bool{"readOnlyHint": true}}}}
			}
			m.Ops = []manifest.Op{
				{ID: "demo.page.get", Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{}, Routes: by("GET")},
				{ID: "demo.page.sum", Version: 1, Kind: manifest.KindWrite, Risk: 2, Effects: []string{}, Routes: by("PUT"), Reads: []string{"demo.page.get"},
					Wire: manifest.WireMulti, Idempotency: manifest.IdempotencyAtMostOnce},
			}
			e := newCapEnv(t, conn, m, func(string, string) string { return `{"id":"api"}` }, func(cfg *opruntime.Config) {
				cfg.Clock, cfg.Audit = testkit.NewClock(ruleStart.Add(-time.Hour)), (&auditSink{}).append
			})
			e.byTool(`{"result":{"structuredContent":{"id":"tool"}}}`)
			next := e.router.Func
			e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				res, err := next(req)
				if req.Exec.GetMcp() != nil {
					res.Result.CredentialSlot = manifest.MCPSignIn
				}
				return res, err
			}
			var used core.UsedSlots
			res, err := e.runIn(core.WithUsedSlots(t.Context(), &used), t, "demo.page.sum", `{"title":"a"}`, core.OutcomeAllow)
			if err != nil || res.Way != c.way || res.KeptWay != c.kept || !slices.Equal(used.List(), c.slots) {
				t.Errorf("way %q, kept as %q, by %q, %v; want %q, %q and %q", res.Way, res.KeptWay, used.List(), err, c.way, c.kept, c.slots)
			}
		})
	}
}

// A connection that holds the sign-in for the service's MCP servers goes there for an agent before the rule's date too. What counts is
// that the sign-in is there: a tool call that fails isn't repeated by the API. Once only the tool is left, a call without the
// sign-in is refused before anybody is asked and says what an admin does.
func TestProviderRuleFollowsTheSignIn(t *testing.T) {
	was := principal
	t.Cleanup(func() { principal = was })
	before := ruleStart.Add(-time.Hour)
	own := appuse.Slot{Mode: appuse.Hosted, Occupied: true, Caller: appuse.CallerNamed}
	down := errors.New("down")
	for name, c := range map[string]struct {
		p       core.Principal
		at      time.Time
		known   map[string]appuse.Slot
		asked   error
		toolErr bool
		hosted  bool
		want    string // the output's id, else what the refusal says
		sent    int
	}{
		"signed in, before":           {p: was, at: before, known: map[string]appuse.Slot{"default": own, "mcp": own}, want: "tool", sent: 1},
		"signed in, the tool fails":   {p: was, at: before, known: map[string]appuse.Slot{"default": own, "mcp": own}, toolErr: true, want: "rejected by the service", sent: 1},
		"not signed in, before":       {p: was, at: before, known: map[string]appuse.Slot{"default": own}, want: "api", sent: 1},
		"not signed in, after":        {p: was, at: ruleStart, known: map[string]appuse.Slot{"default": own}, want: "--slot mcp"},
		"an account of a product":     {p: was, at: ruleStart, known: map[string]appuse.Slot{"default": own}, hosted: true, want: "pool oauth-app for-agents), and after that the account's person connects it again"},
		"emptied, after":              {p: was, at: ruleStart, known: map[string]appuse.Slot{"default": own, "mcp": {Caller: appuse.CallerNamed}}, want: "--slot mcp"},
		"nothing reported, after":     {p: was, at: ruleStart, want: "tool", sent: 1},
		"nobody can say, and it asks": {p: was, at: before, asked: down, want: "down"},
		"signed in, without an agent": {p: withoutAgent(was), at: ruleStart, known: map[string]appuse.Slot{"default": own, "mcp": own}, asked: down, want: "api", sent: 1},
	} {
		t.Run(name, func(t *testing.T) {
			principal = c.p
			e := ruleEnvWith(t, testkit.NewClock(c.at), func(m *manifest.Manifest) {
				m.Fence[manifest.MCPSignIn], m.MCP[0].Client = []string{"https://mcp.demo.example/docs"}, manifest.MCPClientOwn
				m.MCP[0].OneClient = "one_app"
			}, func(cfg *opruntime.Config) {
				cfg.HostsApp = func(context.Context, core.WorkspaceID, core.ConnectionID) bool { return c.hosted }
				cfg.SignIns = func(_ context.Context, _ core.WorkspaceID, cons ...core.ConnectionID) (consents.Known, error) {
					return consents.Known{cons[0]: c.known}, c.asked
				}
			})
			if c.toolErr {
				e.byTool(`{"result":{"isError":true,"content":[{"type":"text","text":"no access"}]}}`)
			}
			def, op, err := e.cat.Resolve(t.Context(), principal, e.conn, "demo.page.get", 0)
			if err != nil {
				t.Fatal(err)
			}
			in := json.RawMessage(`{"title":"a"}`)
			d, _, err := e.rt.Describe(t.Context(), principal, def, op, in)
			var res core.RunResult
			if err == nil {
				res, err = e.rt.Run(t.Context(), core.RunRequest{Call: "call_1", Descriptor: d, Decision: core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}},
					Def: def, Op: op, Input: in, DH: [32]byte{1}})
			}
			got := string(res.Output)
			if err != nil {
				got = err.Error()
			}
			if c.hosted && (strings.Contains(got, "kelso connections") || strings.Contains(got, "an admin")) {
				t.Errorf("advice that nobody there can follow: %s", got)
			}
			if !strings.Contains(got, c.want) || e.sent() != c.sent {
				t.Errorf("%s, %d sent; want %q and %d", got, e.sent(), c.want, c.sent)
			}
		})
	}
}
