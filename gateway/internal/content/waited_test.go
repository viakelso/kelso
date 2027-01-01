package content_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/screen"
)

// changedBetween is the real approval service, where between runs before the second Wait: after an answer was prepared, and
// before the last look at what its caller may be told.
type changedBetween struct {
	core.ApprovalService
	between func()
	waits   int
}

func (c *changedBetween) Wait(ctx context.Context, p core.Principal, id core.ApprovalID, _ time.Duration) (core.Approval, core.ApprovalAccess, error) {
	if c.waits++; c.waits == 2 {
		c.between()
	}
	return c.ApprovalService.Wait(ctx, p, id, 0) // at once, so that the caller's time is left
}

// What changes while the answer to a wait is prepared counts for that answer: a data rule that is tightened masks the preview
// that leaves, and a decision shows. Without time left for another preparation nothing leaves.
func TestWaitedReleaseShowsWhatHoldsByThen(t *testing.T) {
	const addr = "review@example.com"
	for name, c := range map[string]struct {
		between func(w *world, id core.ApprovalID)
		clear   bool // the address may still be shown
		status  gen.ApprovalStatus
	}{
		"nothing changes": {func(*world, core.ApprovalID) {}, true, "pending"},
		"a rule masks addresses": {func(w *world, _ core.ApprovalID) {
			w.rules = []screen.DataRule{{Name: "emails", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindEmail}},
				Action: screen.ActionMask}}
		}, false, "pending"},
		"it is approved": {func(w *world, id core.ApprovalID) { w.approve(id) }, true, "approved"},
	} {
		for timeout, inTime := range map[int]bool{30: true, 0: false} {
			t.Run(name+map[bool]string{true: "", false: ", no time left"}[inTime], func(t *testing.T) {
				w := newWorld(t)
				a, err := w.svc.Request(w.ctx, w.agent, w.withhold(w.agent, "mail "+addr+" today"))
				if err != nil {
					t.Fatal(err)
				}
				srv := w.rest(&changedBetween{ApprovalService: w.apr, between: func() { c.between(w, a.ID) }})
				res, err := srv.WaitApproval(core.WithPrincipal(w.ctx, w.owner), gen.WaitApprovalRequestObject{Approval: string(a.ID),
					Params: gen.WaitApprovalParams{Timeout: &timeout}})
				if !inTime && name != "nothing changes" {
					if code(err) != problem.Transient || res != nil {
						t.Fatalf("%+v %v, want transient", res, err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				out := res.(gen.WaitApproval200JSONResponse)
				body, _ := json.Marshal(out)
				if out.Approval.Status != c.status || strings.Contains(string(body), addr) != c.clear || !strings.Contains(string(body), "today") {
					t.Errorf("answered %s", body)
				}
			})
		}
	}
}

// rest is the REST API over the world's services and apr.
func (w *world) rest(apr core.ApprovalService) *httpapi.Server {
	w.t.Helper()
	srv, err := httpapi.New(httpapi.Config{Workspace: w.wsp, PublicOrigin: origin, Approvals: apr, Results: w.results, Pipeline: w.p,
		Audit: w.audit, AuditMembers: &fakes.Membership{}, Catalog: &fakes.Catalog{}, Policy: &fakes.PolicyEngine{}, Clock: w.clock,
		Consents: consents.New(w.st.WithWorkspace),
		Tokens:   &fakes.TokenService{}, TokenAdmin: &fakes.TokenAdmin{}, Authenticator: struct{ core.Authenticator }{},
		Passkeys: struct{ core.PasskeyService }{}, AS: struct{ core.AuthorizationServer }{}, PolicyStore: struct{ core.PolicyStore }{}})
	if err != nil {
		w.t.Fatal(err)
	}
	return srv
}
