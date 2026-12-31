package opruntime_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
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

type usageLog struct{ counted []store.MCPUsageAddParams }

func (l *usageLog) Count(u store.MCPUsageAddParams) { l.counted = append(l.counted, u) }

func sentTimes(r *brokerv1.ExecResult, n uint32) *brokerv1.ExecResult {
	r.CallsSent = &n
	return r
}

// Every call that went out counts, with the service's weight, on the service's day at the sending and for whom it was. How
// often it went out is what the broker says, whatever became of the call; of one that doesn't say, all but a refused one did.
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
		"no session":   {sentTimes(&brokerv1.ExecResult{Status: brokerv1.ExecResult_FAILED, Refusal: grant.RefusalUpstreamError}, 0), 0},
		"too long":     {sentTimes(&brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalResponseTooLarge}, 1), 1},
		"repeated":     {sentTimes(toolResult(`{"result":{"structuredContent":{"id":"p1"}}}`), 2), 2},
		"nonsense":     {sentTimes(toolResult(`{"result":{"structuredContent":{"id":"p1"}}}`), 4000000000), 2},
	}
	for name, c := range answers {
		log := &usageLog{}
		e := usageEnv(t, log, c.res)
		if _, err := e.run(t, "demo.page.find", `{"title":"a"}`, core.OutcomeAllow); name == "answered" && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if len(log.counted) != min(c.count, 1) {
			t.Errorf("%s: %+v", name, log.counted)
			continue
		}
		want := store.MCPUsageAddParams{WorkspaceID: "wsp_t", ConnectionID: "con_c", Server: "docs", Day: "2027-01-14",
			Consumer: "app_01", Weight: 10 * int64(c.count)}
		if c.count > 0 && log.counted[0] != want {
			t.Errorf("%s: %+v", name, log.counted[0])
		}
	}
}

// A database that doesn't answer holds up no call: the answer comes at once, counts that find no place are dropped, a write ends
// after its time, and the counts after it are written.
func TestCountingHoldsUpNoCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		var written atomic.Int64
		stuck := true
		log := opruntime.NewUsageLog(func(ctx context.Context, _ core.WorkspaceID, _ func(*store.Queries) error) error {
			if stuck {
				stuck = false
				<-ctx.Done()
				return ctx.Err()
			}
			written.Add(1)
			return nil
		}, slog.New(slog.NewTextHandler(&out, nil)))
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); log.Run(ctx) }()
		e := usageEnv(t, log, toolResult(`{"result":{"structuredContent":{"id":"p1"}}}`))
		start := time.Now()
		if _, err := e.run(t, "demo.page.find", `{"title":"a"}`, core.OutcomeAllow); err != nil {
			t.Fatal(err)
		}
		synctest.Wait() // its count is being written
		for range 1003 {
			log.Count(store.MCPUsageAddParams{})
		}
		if d := time.Since(start); d != 0 {
			t.Errorf("held up for %s", d)
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if s := out.String(); written.Load() != 1000 || strings.Count(s, "\n") != 2 || !strings.Contains(s, "connection=con_c") || !strings.Contains(s, "calls=3") {
			t.Errorf("%d written; %s", written.Load(), s)
		}
		cancel()
		<-done
	})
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
	clock := testkit.NewClock(time.Date(2027, 1, 15, 7, 0, 0, 0, time.UTC))
	e := newCapEnv(t, c, m, nil, func(cfg *opruntime.Config) {
		cfg.Clock, cfg.Usage = clock, log
	})
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		clock.Advance(2 * time.Hour) // the answer comes on the service's next day
		res.ExecId = req.Exec.GetExecId()
		return core.ExecResult{Result: res}, nil
	}
	return e
}
