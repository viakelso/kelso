package opruntime_test

import (
	"context"
	"errors"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

type usageLog struct {
	counted []store.MCPUsageAddParams
	err     error
}

func (l *usageLog) Count(_ context.Context, u store.MCPUsageAddParams) error {
	l.counted = append(l.counted, u)
	return l.err
}

// Every call that went out counts, with the service's weight, on the service's day and for whom it was: a failed one and one
// whose answer was lost too, and none that the broker refused. A count that can't be written doesn't fail the call.
func TestCallsToALimitedServerAreCounted(t *testing.T) {
	was := principal
	t.Cleanup(func() { principal = was })
	principal.App = "app_01"
	answers := map[string]struct {
		res   *brokerv1.ExecResult
		count int
	}{
		"answered":     {toolResult(`{"result":{"structuredContent":{"id":"p1"}}}`), 1},
		"a tool error": {toolResult(`{"result":{"isError":true}}`), 1},
		"answer lost":  {&brokerv1.ExecResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalUpstreamError}, 1},
		"never sent":   {&brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalDefinitionChanged}, 0},
	}
	for name, c := range answers {
		log := &usageLog{err: errors.New("no database")}
		e := usageEnv(t, log, c.res)
		if _, err := e.run(t, "demo.page.find", `{"title":"a"}`, core.OutcomeAllow); name == "answered" && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if len(log.counted) != c.count {
			t.Errorf("%s: counted %d times", name, len(log.counted))
			continue
		}
		want := store.MCPUsageAddParams{WorkspaceID: "wsp_t", ConnectionID: "con_c", Server: "docs", Day: "2027-01-14",
			KeepFrom: "2026-12-11", Consumer: "app_01", Weight: 10}
		if c.count == 1 && log.counted[0] != want {
			t.Errorf("%s: %+v", name, log.counted[0])
		}
	}
}

func usageEnv(t *testing.T, log opruntime.MCPUsage, res *brokerv1.ExecResult) *capEnv {
	c := kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{
		kit.Op[toolIn, toolOut]{ID: "demo.page.find", Version: 1, Title: "Find", Summary: "Find {title}",
			Run: func(ctx kit.Ctx, in toolIn) (out toolOut, err error) {
				return out, kit.CallTool(ctx, "docs/find", map[string]any{"name": in.Title}, &out)
			}},
	}}
	m := manifest.Manifest{ID: "demo", Version: "1.0.0", Contract: manifest.ContractVersion,
		Auth:  manifest.Auth{Variants: []manifest.AuthVariant{{ID: "token", Kind: "bearer"}}},
		Fence: map[string][]string{"default": {"https://mcp.demo.example/docs"}},
		MCP: manifest.MCPServers{{ID: "docs", URL: "https://mcp.demo.example/docs", Daily: &manifest.DailyLimit{Calls: 100,
			TimeZone: "America/Los_Angeles", Weights: map[string]int{"find": 10}, URL: "https://demo.example/limits"}}},
		Ops: []manifest.Op{{ID: "demo.page.find", Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{},
			Routes: []manifest.Route{{Tool: &manifest.ToolRoute{Name: "docs/find"}}}}}}
	e := newCapEnv(t, c, m, nil, func(cfg *opruntime.Config) {
		cfg.Clock, cfg.Usage = testkit.NewClock(time.Date(2027, 1, 15, 7, 0, 0, 0, time.UTC)), log
	})
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		res.ExecId = req.Exec.GetExecId()
		return core.ExecResult{Result: res}, nil
	}
	return e
}
