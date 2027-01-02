package opruntime_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// toolReadEnv is ruleEnv with a write that reads the page first, for its preview, its plan and its own check. The service
// counts the calls to its tools.
func toolReadEnv(t *testing.T, clock core.Clock, log opruntime.MCPUsage, sink *auditSink, alter ...func(*manifest.Manifest)) *capEnv {
	read := func(ctx kit.Ctx, in toolIn) (out toolOut, err error) {
		return out, kit.ReadOp(ctx, "demo.page.get", in, &out)
	}
	c := kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{
		kit.Op[toolIn, toolOut]{ID: "demo.page.get", Version: 1, Title: "Get", Summary: "Get {title}",
			Run: func(ctx kit.Ctx, in toolIn) (out toolOut, err error) {
				if kit.ByTool(ctx) {
					err := kit.CallTool(ctx, "docs/get", map[string]any{"name": in.Title}, &out)
					switch se := (*kit.Error)(nil); {
					case errors.As(err, &se) && se.Message == "too long":
						return out, kit.CallTool(ctx, "docs/get", map[string]any{"name": in.Title, "short": true}, &out)
					case errors.As(err, &se) && se.Message == "locked":
						return out, &kit.CallError{Code: problem.Conflict, Reason: "the page is locked"}
					}
					return out, err
				}
				return out, ctx.Do(&kit.Request{Method: "GET", PathTemplate: "/pages/{title}", PathParams: map[string]string{"title": in.Title}}, &out)
			}},
		kit.Op[toolIn, toolOut]{ID: "demo.page.set", Version: 1, Title: "Set", Summary: "Set {title}",
			Run: func(ctx kit.Ctx, in toolIn) (toolOut, error) {
				now, err := read(ctx, in)
				if err != nil {
					return toolOut{}, err
				}
				if kit.ByTool(ctx) {
					err = kit.CallTool(ctx, "docs/set", map[string]any{"id": now.ID}, nil)
				} else {
					err = ctx.Do(&kit.Request{Method: "PUT", PathTemplate: "/pages/{title}", PathParams: map[string]string{"title": in.Title}}, nil)
				}
				return now, err
			},
			Preview: func(ctx kit.Ctx, in toolIn) (kit.Preview, error) {
				now, err := read(ctx, in)
				return kit.Preview{Text: "now " + now.ID}, err
			}},
	}}
	m := ruleManifest()
	m.MCP[0].Daily = &manifest.DailyLimit{Calls: 100, TimeZone: "UTC", URL: "https://demo.example/limits"}
	m.Ops = []manifest.Op{
		{ID: "demo.page.get", Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{}, Routes: []manifest.Route{
			{Method: "GET", Path: "/pages/{title}"}, {Tool: &manifest.ToolRoute{Name: "docs/get", Hints: map[string]bool{"readOnlyHint": true}}}}},
		{ID: "demo.page.set", Version: 1, Kind: manifest.KindWrite, Risk: 2, Effects: []string{}, Wire: manifest.WireSingle, Reads: []string{"demo.page.get"},
			Idempotency: manifest.IdempotencyAtMostOnce, Routes: []manifest.Route{{Method: "PUT", Path: "/pages/{title}"}, {Tool: &manifest.ToolRoute{Name: "docs/set"}}}},
	}
	for _, f := range alter {
		f(&m)
	}
	e := newCapEnv(t, c, m, func(string, string) string { return `{"id":"api"}` }, func(cfg *opruntime.Config) {
		cfg.Clock, cfg.Usage, cfg.Audit = clock, log, sink.append
		cfg.Screen = opruntime.ReadScreenFunc(func(_ context.Context, _ core.Principal, _ core.ConnectionID, _ string, _ int, out json.RawMessage) (json.RawMessage, error) {
			return []byte(strings.Replace(string(out), "tool", "screened", 1)), nil
		})
	})
	e.byTool(`{"result":{"structuredContent":{"id":"tool"}}}`)
	return e
}

// byTool has the router answer tool calls with answer.
func (e *capEnv) byTool(answer string) {
	byHTTP := e.router.Func
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		if req.Exec.GetMcp() == nil {
			return byHTTP(req)
		}
		r := toolResult(answer)
		r.ExecId = req.Exec.GetExecId()
		return core.ExecResult{Result: r}, nil
	}
}

// ways names what the router got: the grant's op and the way it went.
func (e *capEnv) ways(t *testing.T) string {
	t.Helper()
	var out []string
	for _, r := range e.router.Requests {
		g, err := grant.Verify(r.Exec.GetGrant(), grant.Keyset{V: 1, Wsp: "wsp_t", Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.pub}}})
		if err != nil {
			t.Fatal(err)
		}
		if read := g.Act.Op == "demo.page.get@1"; read != (g.Cls.Kind == manifest.KindRead) || read && (g.Act.DH != nil || len(g.Dec.Rules) != 1 || !strings.HasPrefix(g.Dec.Rules[0], "kelso.read.")) {
			t.Errorf("grant %+v", g)
		}
		out = append(out, g.Act.Op+" "+g.Act.K)
	}
	return strings.Join(out, ", ")
}

// The reads of an operation take its way, whichever that is: its preview's, screened like any, and its check before the write.
// Each is a read of the read op under a grant and an entry of its own, and counts towards the service's limit as often as the
// broker sent it.
func TestReadsTakeTheOpsWay(t *testing.T) {
	for name, c := range map[string]struct {
		early   bool
		want    string
		preview string
		counted int64
	}{
		"by the API":  {true, "demo.page.get@1 http, demo.page.get@1 http, demo.page.set@1 http", "now api", 0},
		"by the tool": {false, "demo.page.get@1 mcp, demo.page.get@1 mcp, demo.page.set@1 mcp", "now screened", 5},
	} {
		at := ruleStart
		if c.early {
			at = at.Add(-1)
		}
		log, sink := &usageLog{}, &auditSink{}
		e := toolReadEnv(t, testkit.NewClock(at), log, sink)
		once := e.router.Func
		e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
			res, err := once(req)
			if call := req.Exec.GetMcp(); call != nil && call.GetEgress() == manifest.KindRead {
				sentTimes(res.Result, 2) // after a renewed sign-in
			}
			return res, err
		}
		ctx := context.Background()
		def, op, err := e.cat.Resolve(ctx, principal, e.conn, "demo.page.set", 0)
		if err != nil {
			t.Fatal(err)
		}
		p, err := e.rt.Preview(ctx, principal, def, op, json.RawMessage(`{"title":"a"}`))
		if err != nil || p.Text != c.preview {
			t.Errorf("%s: preview %q, %v", name, p.Text, err)
		}
		if _, err := e.run(t, "demo.page.set", `{"title":"a"}`, core.OutcomeAllow); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if got := e.ways(t); got != c.want {
			t.Errorf("%s: sent %s", name, got)
		}
		var counted int64
		for _, u := range log.counted {
			counted += u.Weight
		}
		if counted != c.counted {
			t.Errorf("%s: %d counted", name, counted)
		}
		reads := 0
		for _, a := range sink.all() {
			if a.Event == opruntime.EventRead && a.Fields["op"] == "demo.page.get@1" && a.Fields["grant"] != nil {
				reads++
			}
		}
		if reads != 2 {
			t.Errorf("%s: %d reads audited", name, reads)
		}
	}
}

// What a call brought is bound to the credential that its broker used for it, even if another manifest predicted a different
// slot. A broker that doesn't say, or says what can't be, leaves all predictions. The API uses the connection's own.
func TestACallTellsBySlot(t *testing.T) {
	both := []string{"default", manifest.MCPSignIn}
	for name, c := range map[string]struct {
		early bool
		says  string
		want  []string
		own   bool
	}{
		"by the API":                     {true, "", []string{"default"}, false},
		"the sign-in for the tools":      {false, manifest.MCPSignIn, []string{manifest.MCPSignIn}, false},
		"the connection's own":           {false, "default", []string{"default"}, false},
		"a broker from before":           {false, "", both, false},
		"a slot that it can't be by":     {false, "stream", both, false},
		"another manifest chose default": {false, "default", []string{"default"}, true},
	} {
		at := ruleStart
		if c.early {
			at = at.Add(-1)
		}
		sink := &auditSink{}
		e := toolReadEnv(t, testkit.NewClock(at), &usageLog{}, sink, func(m *manifest.Manifest) {
			m.Fence[manifest.MCPSignIn] = []string{"https://mcp.demo.example/docs"}
			if c.own {
				m.MCP[0].Client = manifest.MCPClientOwn
			}
		})
		next := e.router.Func
		e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
			res, err := next(req)
			if req.Exec.GetMcp() != nil {
				res.Result.CredentialSlot = c.says
			}
			return res, err
		}
		var used core.UsedSlots
		if _, err := e.runIn(core.WithUsedSlots(t.Context(), &used), t, "demo.page.set", `{"title":"a"}`, core.OutcomeAllow); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := used.List(); !slices.Equal(got, c.want) {
			t.Errorf("%s: came by %v, want %v", name, got, c.want)
		}
		for _, a := range sink.all() {
			if got, _ := a.Fields["slots"].([]string); a.Event == opruntime.EventRead && !slices.Equal(got, core.CameBy("", "", c.want...).Slots) {
				t.Errorf("%s: the read is logged as by %v", name, got)
			}
		}
	}
}

// A read that its tool refuses stops the write before it is sent, and a page the tool doesn't have or a broken tool never
// becomes a preview.
func TestFailedToolReadsFailClosed(t *testing.T) {
	for name, c := range map[string]struct {
		res  *brokerv1.ExecResult
		want problem.Code
	}{
		"the tool failed":  {toolResult(`{"result":{"isError":true,"content":[{"type":"text","text":"no"}]}}`), problem.UpstreamError},
		"no answer":        {&brokerv1.ExecResult{Status: brokerv1.ExecResult_OK, Mcp: &brokerv1.McpResult{}}, problem.UpstreamError},
		"the tool changed": {&brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalDefinitionChanged}, problem.UpstreamError},
	} {
		e := toolReadEnv(t, testkit.NewClock(ruleStart), nil, &auditSink{})
		e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
			c.res.ExecId = req.Exec.GetExecId()
			return core.ExecResult{Result: c.res}, nil
		}
		ctx := context.Background()
		def, op, err := e.cat.Resolve(ctx, principal, e.conn, "demo.page.set", 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.rt.Preview(ctx, principal, def, op, json.RawMessage(`{"title":"a"}`)); kelso.CodeOf(err) != c.want {
			t.Errorf("%s: preview %v, want %s", name, err, c.want)
		}
		if _, err := e.run(t, "demo.page.set", `{"title":"a"}`, core.OutcomeAllow); err == nil || e.sent() != 2 {
			t.Errorf("%s: run %v, %d sent, want the two reads alone", name, err, e.sent())
		}
	}
}

// A provider's rule that leaves the read no way is the error of the whole call, and names the provider.
func TestReadWithoutAWayNamesTheRule(t *testing.T) {
	e := toolReadEnv(t, testkit.NewClock(ruleStart), nil, &auditSink{}, func(m *manifest.Manifest) { m.Ops[0].Routes = m.Ops[0].Routes[:1] })
	ctx := context.Background()
	def, op, err := e.cat.Resolve(ctx, principal, e.conn, "demo.page.set", 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.rt.Preview(ctx, principal, def, op, json.RawMessage(`{"title":"a"}`))
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.ProviderRule || !strings.Contains(ke.Detail, "Demo's rule") || e.sent() != 0 {
		t.Errorf("%v, %d sent", err, e.sent())
	}
}

// A tool that refuses one form of a page may give another: then the read has succeeded, and so do the preview and the write. If the
// read op refuses the page for what the tool said, that is the call's error, with its reason.
func TestReadThatGoesOnAfterItsToolRefuses(t *testing.T) {
	for says, want := range map[string]problem.Code{"too long": "", "locked": problem.Conflict} {
		wrong := func(err error) bool { return (err != nil) != (want != "") || err != nil && kelso.CodeOf(err) != want }
		e := toolReadEnv(t, testkit.NewClock(ruleStart), nil, &auditSink{})
		next := e.router.Func
		e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
			if call := req.Exec.GetMcp(); call.GetTool() == "get" && !strings.Contains(string(call.GetArguments()), "short") {
				r := toolResult(`{"result":{"isError":true,"content":[{"type":"text","text":"` + says + `"}]}}`)
				r.ExecId = req.Exec.GetExecId()
				return core.ExecResult{Result: r}, nil
			}
			return next(req)
		}
		ctx := context.Background()
		def, op, err := e.cat.Resolve(ctx, principal, e.conn, "demo.page.set", 0)
		if err != nil {
			t.Fatal(err)
		}
		p, err := e.rt.Preview(ctx, principal, def, op, json.RawMessage(`{"title":"a"}`))
		if wrong(err) || want == "" && p.Text != "now screened" || want != "" && !strings.Contains(err.Error(), "the page is locked") {
			t.Errorf("%s: preview %q, %v", says, p.Text, err)
		}
		if _, err := e.rt.Plan(ctx, principal, def, op, json.RawMessage(`{"title":"a"}`)); wrong(err) {
			t.Errorf("%s: plan %v", says, err)
		}
		if _, err := e.run(t, "demo.page.set", `{"title":"a"}`, core.OutcomeAllow); wrong(err) {
			t.Errorf("%s: run %v", says, err)
		}
	}
}
