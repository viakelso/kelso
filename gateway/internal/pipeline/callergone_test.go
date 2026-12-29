package pipeline_test

import (
	"context"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/pipeline"
)

// A call the broker ran is logged even when its caller goes meanwhile (a client that times out while the service is
// slow): without its entry the broker's receipt reads at reconcile as an execution the gateway hid.
func TestCallerGoneStillLogged(t *testing.T) {
	for name, tc := range map[string]struct {
		answer func(req core.ExecRequest) (core.ExecResult, error)
		event  string
		status string
	}{
		"while the broker runs it": {func(core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{}, context.Canceled
		}, "call.failed", "unknown"},
		"after the service answered": {okRepo, "call.completed", pipeline.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				cancel() // the caller goes while the request runs
				return tc.answer(req)
			}
			b, _ := json.Marshal(repoIn)
			_, _ = w.p.Call(ctx, pipeline.CallRequest{Principal: w.principal(), Connection: "work-github",
				Op: "github.repo.get", Input: b})
			es := w.audit.Entries()
			if len(es) != 1 || es[0].Event != tc.event || es[0].Fields["grant"] == nil {
				t.Fatalf("audit %+v", es)
			}
			if r, _ := es[0].Fields["result"].(map[string]any); r["status"] != tc.status {
				t.Fatalf("result %v", es[0].Fields["result"])
			}
		})
	}
}
