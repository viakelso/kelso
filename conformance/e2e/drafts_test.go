package e2e

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
)

// TestDraftsEnd: a Slack draft kelso made is a scheduled message that posts itself once nothing renews it. Removing its
// connection, and its owner's leaving, delete it at Slack while the broker still holds the credential.
func TestDraftsEnd(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	step := func(s string) { t.Logf("=== %s", s) }

	step("a gateway, a broker, a member; a shared Slack connection and the member's own")
	w.initGateway()
	w.startGateway()
	owner := newBrowser(t, w)
	owner.enrol(w.enrol)
	owner.signIn()
	w.owner = owner
	w.fakes.Clock.Set(time.Now()) // Slack's bound for a post time is counted from its own clock
	h := w.joinBroker(owner, "broker-a")
	member, memberID := w.joinByInvite(owner, "member", "Mo")

	slack := func(b *browser, label, scope, token string) connection {
		t.Helper()
		var c connection
		b.must(http.StatusCreated, request{method: "POST", route: "/v1/admin/connections", stepUp: true,
			body: map[string]any{"connector": "slack", "label": label, "broker_group": w.brokerGroup(owner),
				"scope": scope, "shortcut": "approve-writes"}}).decode(t, &c)
		w.waitConnection(b, c.ID, "the broker's stored record", func(c connection) bool { return c.StoredCeiling != nil })
		w.sealCredential(b, c.ID, h.sas, token)
		cj, _ := json.Marshal(readWriteCeiling())
		h.cmd(string(cj), "ceiling", "apply", "--connection", c.ID)
		return w.waitConnection(b, c.ID, "the read_write ceiling", func(c connection) bool {
			return c.StoredCeiling != nil && c.StoredCeiling.Access == "read_write"
		})
	}
	shared := slack(owner, "team-slack", "shared", fakes.SlackBotToken)
	personal := slack(member, "mo-slack", "personal", fakes.SlackUserViewToken)

	draft := func(b *browser, a *agent, label, text string) string {
		t.Helper()
		r := a.op(label, "slack.draft.create", map[string]any{"channel": fakes.SlackGeneral, "text": text})
		if r.status != http.StatusAccepted {
			t.Fatalf("draft: %d %s, want 202", r.status, r.body)
		}
		var held heldCall
		r.decode(t, &held)
		b.approve(held.Approval.ID, "slack.draft.create")
		if done := a.wait(held.Approval.ID); status(done) != "executed" {
			t.Fatalf("draft: %v", done)
		}
		for _, m := range w.fakes.Slack.Scheduled() {
			if m.Text == text {
				return m.ID
			}
		}
		t.Fatalf("Slack has no draft %q", text)
		return ""
	}
	atSlack := func(id string) bool {
		return slices.ContainsFunc(w.fakes.Slack.Scheduled(), func(m fakes.SlackScheduled) bool { return m.ID == id })
	}
	ocli, mcli := w.newCLI("owner-cli"), w.newCLI("member-cli")
	ocli.login(owner)
	mcli.login(member)
	oag, _ := ocli.newAgent("owner-agent", "--connections", shared.Label, "--ttl", "1h", "--resource", "api")
	mag, _ := mcli.newAgent("member-agent", "--connections", personal.Label, "--ttl", "1h", "--resource", "api")

	step("drafts on both connections")
	one, two := draft(owner, oag, shared.Label, "Shared draft one"), draft(owner, oag, shared.Label, "Shared draft two")
	own := draft(member, mag, personal.Label, "Mo's draft")

	type drafts struct {
		Waiting      int        `json:"waiting"`
		FirstPostsAt *time.Time `json:"first_posts_at"`
		Deleted      *int       `json:"deleted"`
	}
	type answer struct {
		Status           string  `json:"status"`
		DisabledAtBroker *bool   `json:"disabled_at_broker"`
		DeletedAtBroker  bool    `json:"deleted_at_broker"`
		Drafts           *drafts `json:"drafts"`
	}

	step("removing the shared connection deletes its drafts at Slack, and leaves what kelso didn't make")
	var removed answer
	owner.must(http.StatusOK, request{method: "POST", route: "/v1/admin/connections/{connection}/remove", stepUp: true,
		params: map[string]string{"connection": shared.ID}}).decode(t, &removed)
	if d := removed.Drafts; removed.Status != "removed" || d == nil || d.Deleted == nil || *d.Deleted != 2 || d.Waiting != 0 {
		t.Errorf("the answer to removing: %+v, drafts %+v", removed, d)
	}
	if removed.DisabledAtBroker == nil || !*removed.DisabledAtBroker || removed.DeletedAtBroker {
		t.Errorf("the broker still has the removed connection enabled: %v", removed.DisabledAtBroker)
	}
	if atSlack(one) || atSlack(two) {
		t.Errorf("drafts of the removed connection are still scheduled at Slack: %+v", w.fakes.Slack.Scheduled())
	}
	if !atSlack(fakes.SlackScheduledSoon) || !atSlack(own) {
		t.Errorf("another message was deleted: %+v", w.fakes.Slack.Scheduled())
	}

	step("disabling deletes nothing, and says what waits")
	var off answer
	member.must(http.StatusOK, request{method: "POST", route: "/v1/admin/connections/{connection}/disable",
		params: map[string]string{"connection": personal.ID}}).decode(t, &off)
	if d := off.Drafts; off.Status != "disabled" || d == nil || d.Waiting != 1 || d.Deleted != nil || d.FirstPostsAt == nil ||
		d.FirstPostsAt.Before(time.Now().Add(100*24*time.Hour)) || !atSlack(own) {
		t.Errorf("the answer to disabling: %+v, drafts %+v", off, d)
	}
	h.cmd("", "connection", "enable", personal.ID)
	w.waitConnection(member, personal.ID, "enabled again", func(c connection) bool { return c.Status == "active" })

	step("removing a connection the broker's host has deleted leaves nothing to tell it")
	var early connection
	owner.must(http.StatusCreated, request{method: "POST", route: "/v1/admin/connections", stepUp: true,
		body: map[string]any{"connector": "slack", "label": "early-slack", "broker_group": w.brokerGroup(owner),
			"scope": "shared", "shortcut": "read-only"}}).decode(t, &early)
	w.waitConnection(owner, early.ID, "the broker's stored record", func(c connection) bool { return c.StoredCeiling != nil })
	h.cmd("", "connection", "delete", "--connection", early.ID)
	var late answer
	owner.must(http.StatusOK, request{method: "POST", route: "/v1/admin/connections/{connection}/remove", stepUp: true,
		params: map[string]string{"connection": early.ID}}).decode(t, &late)
	if late.Status != "removed" || late.DisabledAtBroker == nil || !*late.DisabledAtBroker || !late.DeletedAtBroker {
		t.Errorf("the answer to removing it: %+v", late)
	}

	step("the member's leaving deletes the drafts of their personal connection")
	var gone answer
	owner.must(http.StatusOK, request{method: "DELETE", route: "/v1/admin/users/{user}", stepUp: true,
		params: map[string]string{"user": memberID}}).decode(t, &gone)
	if d := gone.Drafts; d == nil || d.Deleted == nil || *d.Deleted != 1 || d.Waiting != 0 {
		t.Errorf("the answer to removing the member: %+v", d)
	}
	if atSlack(own) {
		t.Errorf("the draft of the member who left is still scheduled at Slack: %+v", w.fakes.Slack.Scheduled())
	}
}
