package opruntime_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// signedIn is a connection with both of Google's sign-ins. A nil scopes isn't known.
func signedIn(scopes []string) func(*opruntime.Config) {
	own := appuse.Slot{Mode: appuse.Hosted, Occupied: true, Caller: appuse.CallerNamed}
	tools := own
	tools.Scopes = scopes
	return func(cfg *opruntime.Config) {
		cfg.SignIns = func(_ context.Context, _ core.WorkspaceID, cons ...core.ConnectionID) (consents.Known, error) {
			return consents.Known{cons[0]: {"default": own, manifest.MCPSignIn: tools}}, nil
		}
	}
}

// An operation that has only Google's API reads by it too before the rule's day, although the sign-in for Google's MCP servers is
// there. Their answers have no attachment id, so the download would say that there is nothing to download; and they may leave out
// who organizes an event, so the approver of a cancellation would read that the event stays.
func TestBeforeTheRuleAPIOnlyOperationsReadByTheAPI(t *testing.T) {
	mf, err := manifests.Get("google", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	start, err := time.Parse(time.RFC3339, m.ProviderRules[0].From)
	if err != nil {
		t.Fatal(err)
	}
	e := newCapEnv(t, google.Connector(), m, func(_, path string) string {
		if strings.Contains(path, "/calendars/") {
			return `{"id":"ev1","status":"confirmed","summary":"Plan","organizer":{"email":"owner@example.com","self":true},` +
				`"attendees":[{"email":"bob@example.net"}],"start":{"dateTime":"2027-01-20T10:00:00Z"},"end":{"dateTime":"2027-01-20T11:00:00Z"}}`
		}
		return `{"id":"m1","threadId":"t1","labelIds":["INBOX"],"internalDate":"1700000000000","payload":{"mimeType":"multipart/mixed",` +
			`"headers":[{"name":"From","value":"ann@example.com"}],"parts":[{"partId":"1","mimeType":"text/plain","filename":"a.txt",` +
			`"body":{"attachmentId":"att1","size":3}}]}}`
	}, signedIn(nil), func(cfg *opruntime.Config) {
		cfg.Clock = testkit.NewClock(start.Add(-24 * time.Hour))
		cfg.Screen = opruntime.ReadScreenFunc(func(_ context.Context, _ core.Principal, _ core.ConnectionID, _ string, _ int, out json.RawMessage) (json.RawMessage, error) {
			return out, nil
		})
	})
	res, err := e.run(t, "google.mail.attachment.download", `{"id":"m1","part_id":"1","deliver":"metadata"}`, core.OutcomeAllow)
	if err != nil || !strings.Contains(string(res.Output), "a.txt") {
		t.Errorf("download: %s, %v", res.Output, err)
	}
	def, op, err := e.cat.Resolve(t.Context(), principal, e.conn, "google.calendar.event.delete", 0)
	if err != nil {
		t.Fatal(err)
	}
	p, err := e.rt.Preview(t.Context(), principal, def, op, json.RawMessage(`{"calendar":"primary","event":"ev1","send_updates":"none"}`))
	if b, _ := json.Marshal(p); err != nil || !strings.Contains(string(b), "cancels it for everyone") {
		t.Errorf("preview: %s, %v", b, err)
	}
	for _, r := range e.router.Requests {
		if r.Exec.GetMcp() != nil {
			t.Errorf("%s went out", r.Exec.GetMcp().GetTool())
		}
	}
}

// The entry of a declared read names the sign-in of the way that it took, also of a read that was refused or failed: whoever withdrew
// from that sign-in loses what the entry says.
func TestTheEntryOfAReadNamesTheWayTaken(t *testing.T) {
	for name, c := range map[string]struct {
		at    time.Time
		api   bool // the write has only the API
		limit bool // the read is refused before it is sent
		want  []string
	}{
		"by the tool, failed":               {at: ruleStart, want: []string{manifest.MCPSignIn}},
		"by the tool, refused here":         {at: ruleStart, limit: true, want: []string{manifest.MCPSignIn}},
		"by the API, for an API-only write": {at: ruleStart.Add(-time.Hour), api: true},
	} {
		t.Run(name, func(t *testing.T) {
			sink := &auditSink{}
			e := toolReadEnvWith(t, testkit.NewClock(c.at), nil, sink, func(cfg *opruntime.Config) {
				signedIn(nil)(cfg)
				cfg.ReadRate = opruntime.ReadRate{PerSecond: 1, Burst: 1}
			}, func(m *manifest.Manifest) {
				m.Fence[manifest.MCPSignIn], m.MCP[0].Client = []string{"https://mcp.demo.example/docs"}, manifest.MCPClientOwn
				if c.api {
					m.Ops[1].Routes = m.Ops[1].Routes[:1]
				}
			})
			if c.limit { // the preview takes the only read there is
				def, op, err := e.cat.Resolve(t.Context(), principal, e.conn, "demo.page.set", 0)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := e.rt.Preview(t.Context(), principal, def, op, json.RawMessage(`{"title":"a"}`)); err != nil {
					t.Fatal(err)
				}
			}
			e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				return core.ExecResult{}, kelso.New(problem.BrokerUnavailable, "gone")
			}
			if _, err := e.run(t, "demo.page.set", `{"title":"a"}`, core.OutcomeAllow); err == nil {
				t.Fatal("the read failed and the write went on")
			}
			read := 0
			for _, a := range sink.all() {
				if a.Event != opruntime.EventRead && a.Event != opruntime.EventReadRefused {
					continue
				}
				read++
				if got, _ := a.Fields["slots"].([]string); !slices.Equal(got, c.want) {
					t.Errorf("%s: by %v, want %v", a.Event, got, c.want)
				}
			}
			if read == 0 {
				t.Error("no read in the log")
			}
		})
	}
}

// A sign-in that Google's server doesn't take is told as that, with what to check, and isn't tried again or by the API. One that is
// known to lack the permission is refused before anything is sent.
func TestASignInThatTheToolsDontTake(t *testing.T) {
	const scope = "https://api.demo.example/pages"
	for name, c := range map[string]struct {
		status  brokerv1.ExecResult_Status
		refusal string
		detail  string
		scopes  []string
		code    problem.Code
		says    []string
		sent    int
	}{
		"refused by the server": {brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError, grant.DetailSignInRefused, []string{scope}, problem.UpstreamError,
			[]string{"Demo's MCP server refused", "(credential slot mcp)", "marked for AI agents", "switched on", "ticked", "doesn't use the API instead", "kelso connections oauth c --slot mcp"}, 1},
		"refused, and a question could have come": {brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalUpstreamError, grant.DetailSignInRefused, nil, problem.UnknownOutcome,
			[]string{"Demo's MCP server refused", "do not repeat it"}, 1},
		"expired": {brokerv1.ExecResult_REFUSED, grant.RefusalOAuthRefreshRejected, "", nil, problem.BrokerRefused,
			[]string{"(credential slot mcp) has expired", "kelso connections oauth c --slot mcp"}, 1},
		"the app was refused": {brokerv1.ExecResult_REFUSED, grant.RefusalOAuthClientRejected, "", nil, problem.BrokerRefused,
			[]string{"(credential slot mcp)", "--slot mcp_app --client-id CLIENT_ID"}, 1},
		"another failure": {brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError, "", nil, problem.Transient, []string{"request failed"}, 1},
		"lacks a permission": {scopes: []string{"openid"}, code: problem.ActorMismatch,
			says: []string{"Nothing was sent", "lacks the permission " + scope, "kelso connections oauth c --slot mcp"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := ruleEnvWith(t, testkit.NewClock(ruleStart.Add(-time.Hour)), func(m *manifest.Manifest) {
				m.Fence[manifest.MCPSignIn], m.MCP[0].Client = []string{"https://mcp.demo.example/docs"}, manifest.MCPClientOwn
				m.Ops[0].Scopes = []string{scope}
			}, signedIn(c.scopes))
			e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				if req.Exec.GetMcp() == nil {
					t.Error("it went on by the API")
				}
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: c.status, Refusal: c.refusal,
					RefusalDetail: c.detail, CredentialSlot: manifest.MCPSignIn}}, nil
			}
			def, op, err := e.cat.Resolve(t.Context(), principal, e.conn, "demo.page.get", 0)
			if err != nil {
				t.Fatal(err)
			}
			in := json.RawMessage(`{"title":"a"}`)
			d, _, err := e.rt.Describe(t.Context(), principal, def, op, in)
			if err == nil {
				_, err = e.rt.Run(t.Context(), core.RunRequest{Call: "call_1", Descriptor: d, Decision: core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}},
					Def: def, Op: op, Input: in, DH: [32]byte{1}})
			}
			ke, _ := errors.AsType[*kelso.Error](opruntime.ErrorFor(err))
			if ke == nil || ke.Code != c.code || e.sent() != c.sent {
				t.Fatalf("%v, %d sent", err, e.sent())
			}
			for _, s := range c.says {
				if !strings.Contains(ke.Detail, s) {
					t.Errorf("%q lacks %q", ke.Detail, s)
				}
			}
		})
	}
}
