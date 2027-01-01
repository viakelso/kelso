package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/notify"
	"viakelso.com/kelso/gateway/internal/notify/notifytest"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/pkg/grant"
)

// TestPendingApprovalsNotifyOnce runs the assembled gateway (the approval service's events waking the dispatcher,
// the dispatcher reading eligibility from the approval service, the sealed destination, the Telegram adapter)
// against a fake Bot API: a burst of three requests an agent makes is exactly one message to the owner, with the
// count and the link and nothing of the requests; it is not repeated while they wait.
func TestPendingApprovalsNotifyOnce(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	cli(t, "init", "--origin", "https://gw.test", "--owner-handle", "alice")
	tg := notifytest.Telegram(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The dispatcher's clock moves only when the test says so: on a loaded machine the three requests took longer than
	// a real window, and the first message counted fewer.
	clock := testkit.NewClock(time.Now())
	g, err := assemble(ctx, serveFlags{dir: dir, listen: "127.0.0.1:0", notifyTune: notifyTuning{client: tg.Client(),
		telegramAPI: tg.URL, clock: clock}}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.close)
	wsp := g.cfg.Workspace
	var owner string
	if err := g.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		u, err := q.GetUserByHandle(ctx, string(wsp), "alice")
		owner = u.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	con := ids.New(ids.PrefixConnection)
	seed := fmt.Sprintf(`-- +goose Up
INSERT INTO broker_groups (workspace_id, id, name) VALUES ('%[1]s', '%[2]s', 'notify-e2e');
INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
VALUES ('%[1]s', '%[3]s', 'github', 'github', 1, '%[2]s', 'active', 'tunnel');
`, wsp, ids.New(ids.PrefixBrokerGroup), con)
	if err := testkit.Seed(ctx, db.Admin, fstest.MapFS{"seed.sql": {Data: []byte(seed)}}); err != nil {
		t.Fatal(err)
	}
	token := canary.TelegramBot("e2e")
	// The API's way: stage the destination, then a stepped-up PUT names it. The step-up shows the hint; the request
	// it approves holds only the id.
	sg, err := g.notify.Stage(ctx, wsp, core.UserID(owner),
		notify.Destination{Kind: notify.ChannelTelegram, Telegram: &notify.Telegram{BotToken: token, ChatID: "5550001"}})
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"destination":"` + sg.ID + `"}`)
	details := stepUpDetails(func(context.Context, core.Principal, core.StepUpRequest) ([]string, error) { return nil, nil },
		func() *notify.Service { return g.notify })
	lines, err := details(ctx, core.Principal{Workspace: wsp, ID: core.PrincipalID(owner)},
		core.StepUpRequest{Method: "PUT", Route: "/v1/me/notifications", Body: body})
	if err != nil || len(lines) != 1 || lines[0] != "New destination: Telegram chat …0001 (telegram)" {
		t.Fatalf("step-up details %q: %v", lines, err)
	}
	canary.AssertAbsent(t, "stepped-up request", body)
	if _, _, err := g.notify.Put(ctx, wsp, core.UserID(owner), core.PrincipalID(owner), notify.Update{Staged: sg.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := details(ctx, core.Principal{Workspace: wsp, ID: core.PrincipalID(owner)},
		core.StepUpRequest{Method: "PUT", Route: "/v1/me/notifications", Body: body}); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("a used staged destination: %v", err)
	}
	go g.jobs.Run(ctx)

	// An agent of the owner asks three times within the coalescing window. The comment bodies are canaries: no
	// notification may carry them.
	agent := core.PrincipalID(ids.New(ids.PrefixAgent))
	p := core.Principal{Workspace: wsp, ID: agent, Kind: ids.KindAgent, Level: core.LevelStandard,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(owner), agent}}, Family: core.FamilyID(ids.New(ids.PrefixFamily))}
	for i := range 3 {
		body := canary.New(fmt.Sprintf("comment%d", i))
		input, _ := json.Marshal(map[string]any{"owner": "acme", "repo": "api", "number": 412, "body": body})
		dh, err := grant.DescriptorHash(string(wsp), con, "github.issue.comment.create@1", input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := g.approve.Hold(ctx, core.HoldRequest{Origin: core.CameBy(core.ConnectionID(con), p.Consumer()), Call: core.CallID(ids.New(ids.PrefixCall)), DH: [32]byte(dh),
			Descriptor: core.Descriptor{Workspace: wsp, Tier: core.TierOp, Action: core.ActionCall, Principal: p, Now: time.Now(),
				Connection: core.ConnectionRef{ID: core.ConnectionID(con), Label: "github", Connector: "github", Scope: "shared"},
				Op:         &core.OpRef{ID: "github.issue.comment.create", Version: 1, Kind: "write", Risk: 3}},
			Decision: core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"writes"}}, N: 1,
			Summary: "Comment: " + body, Input: input}); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(tg.Requests()); n != 0 {
		t.Fatalf("%d messages before the coalescing window ended", n)
	}
	clock.Set(time.Now().Add(notify.DefaultCoalesce)) // the requests carry the real time
	g.jobs.Wake(notifyJob, wsp)                       // the job waits by the real clock
	deadline := time.Now().Add(10 * time.Second)
	for len(tg.Requests()) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	clock.Advance(1500 * time.Millisecond)
	for range 15 { // more passes of the dispatcher: nothing further may be sent
		g.jobs.Wake(notifyJob, wsp)
		time.Sleep(100 * time.Millisecond)
	}
	reqs := tg.Requests()
	if len(reqs) != 1 {
		t.Fatalf("%d messages, want exactly one: %+v", len(reqs), reqs)
	}
	if reqs[0].Path != "/bot"+token+"/sendMessage" {
		t.Fatalf("path %q", reqs[0].Path)
	}
	msg := reqs[0].JSON()
	if msg["text"] != "kelso: 3 requests wait for you\nhttps://gw.test/approvals" || msg["chat_id"] != float64(5550001) {
		t.Fatalf("message %s", reqs[0].Body)
	}
	if canary.Contains(reqs[0].Body) || strings.Contains(string(reqs[0].Body), "apr_") || strings.Contains(string(reqs[0].Body), "acme") {
		t.Fatalf("the message carries request content or ids: %s", reqs[0].Body)
	}
	st, _, err := g.notify.Get(ctx, wsp, core.UserID(owner))
	if err != nil || st.LastOKAt == nil || st.LastError != "" {
		t.Fatalf("settings %+v %v", st, err)
	}
}
