package opruntime_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/reach"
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
func ruleEnv(t *testing.T, clock core.Clock) *capEnv {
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
		kit.Op[toolIn, toolOut]{ID: "demo.page.drop", Version: 1, Title: "Drop", Summary: "Drop {title}",
			Run:     func(ctx kit.Ctx, in toolIn) (toolOut, error) { return byAPI(ctx, "DELETE", in) },
			Preview: func(_ kit.Ctx, in toolIn) (kit.Preview, error) { return kit.Preview{Text: in.Title}, nil }},
	}}
	m := ruleManifest()
	m.Ops = []manifest.Op{
		{ID: "demo.page.get", Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{}, Routes: []manifest.Route{
			{Method: "GET", Path: "/pages/{title}"}, {Tool: &manifest.ToolRoute{Name: "docs/get"}}}},
		{ID: "demo.page.drop", Version: 1, Kind: manifest.KindWrite, Risk: 2, Effects: []string{}, Wire: manifest.WireSingle,
			Idempotency: manifest.IdempotencyAtMostOnce, Routes: []manifest.Route{{Method: "DELETE", Path: "/pages/{title}"}}},
	}
	e := newCapEnv(t, c, m, func(string, string) string { return `{"id":"api"}` }, func(cfg *opruntime.Config) { cfg.Clock = clock })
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
		}{{principal, true}, {agent, false}} {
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
