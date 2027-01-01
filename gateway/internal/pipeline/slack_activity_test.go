package pipeline_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	cfakes "viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/manifest"
)

// The actual Slack history operation shares the covered-read policy and whole-read approval, including its fixed end.
func TestSlackActivityUsesTheExistingReadDecision(t *testing.T) {
	mf, err := manifests.Get(slack.ID, slack.Major)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: slack.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	for _, decision := range []core.Outcome{core.OutcomeDeny, core.OutcomeAsk, core.OutcomeAllow} {
		t.Run(string(decision), func(t *testing.T) {
			w := newWorldReg(t, slack.ID, func(c *catalog.Connection) { c.Ref.AccountKey = "person" }, reg)
			w.consents = consents.Known{w.conn.Ref.ID: {"default": {Mode: appuse.Standalone, Occupied: true, Caller: appuse.CallerNamed, App: appuse.OwnApp, Entries: []appuse.SlotEntry{{Workspace: true}}}}}
			env := cfakes.Start(t)
			since := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
			until := since.Add(2 * time.Hour)
			var approvedUntil time.Time
			channel := env.Slack.Activity("C0ACTIVITY")
			channel.Write("", since.Add(time.Minute), 10)
			channel.Write("", since.Add(2*time.Minute), 10)
			w.router.Func = fakeBroker(env, "Bearer "+cfakes.SlackUserToken)
			w.approvals.CountGrants = true
			doc, err := policy.ParseDocument([]byte("version: 1\nconnections: { " + string(w.conn.Ref.ID) + ": {} }\npermissions: { shortcut: full-access }\nrules: [{ id: thread-policy, match: { op: { id: [slack.thread.get] } }, outcome: " + string(decision) + " }]\n"))
			if err != nil {
				t.Fatal(err)
			}
			compiled, err := policy.Compile(doc, policy.WithCovers(policy.NewCoverIndex(&m)))
			if err != nil {
				t.Fatal(err)
			}
			src := policy.NewStaticSource()
			src.Set(w.wsp, compiled)
			engine := policy.NewEngine(src)
			w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
				return engine.Decide(t.Context(), d, dc)
			}

			in := map[string]any{"channel": "C0ACTIVITY", "since": since.Format(time.RFC3339), "until": until.Format(time.RFC3339), "limit": 1}
			r, err := w.call("slack.channel.activity.list", in)
			if decision == core.OutcomeDeny {
				if kelso.CodeOf(err) != problem.PolicyDenied || len(w.router.Requests) != 0 {
					t.Fatalf("denied: %+v %v, sent %d", r, err, len(w.router.Requests))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if decision == core.OutcomeAsk {
				if r.Status != pipeline.StatusApprovalRequired || r.Approval == nil || len(w.router.Requests) != 0 {
					t.Fatalf("held: %+v, sent %d", r, len(w.router.Requests))
				}
				held, err := w.approvals.Get(t.Context(), w.wsp, r.Approval.ID)
				if err != nil {
					t.Fatal(err)
				}
				approvedUntil, err = time.Parse(time.RFC3339, held.Bind["until"])
				if err != nil || !strings.Contains(held.Preview.Text, held.Bind["until"]) {
					t.Fatalf("fixed end absent from preview: %+v", held.Preview)
				}
				r, err = w.approveAndExecute(r.Approval.ID)
				if err != nil {
					t.Fatal(err)
				}
			}
			var page slack.ChannelActivityPage
			if err := json.Unmarshal(r.Output, &page); err != nil || len(page.Items) != 1 || page.Until.After(until) || decision == core.OutcomeAsk && !page.Until.Equal(approvedUntil) || page.Next == "" {
				t.Fatalf("first page: %+v %v %s", page, err, r.Output)
			}
			in["cursor"] = page.Next
			r, err = w.call("slack.channel.activity.list", in)
			if err != nil || r.Status != pipeline.StatusOK {
				t.Fatalf("next page needed a new approval: %+v %v", r, err)
			}
		})
	}
}
