package apps

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/e2e/exampleapp"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/stack"
)

// Direct messages to a user (09 Direct messages to a user): the app posts to a user by id. The write is held
// (outward, and "Send as you" for a person's token), the approval names the conversation the declared read found,
// and once approved the message lands in the account's direct conversation with that user. Opening a direct
// conversation sends nothing and runs at once under trusted-writes.
func TestDirectMessagesToAUser(t *testing.T) {
	t.Parallel()
	env := Shared(t)
	ctx := context.Background()
	app := env.App(t, "DM app", AppOptions{})
	sub, err := app.CreateSubscription(ctx, "app", "approval.requested", "approval.decided", "approval.executed")
	if err != nil {
		t.Fatal(err)
	}
	stop := app.Start(sub.Id, exampleapp.LongPoll)
	t.Cleanup(func() {
		if err := stop(); err != nil {
			t.Error(err)
		}
	})

	t.Run("slack", func(t *testing.T) {
		con := env.Conns["slack-user"].ID
		text := fmt.Sprintf("dm-app-%d", time.Now().UnixNano())
		r, err := app.Op(ctx, con, "slack.dm.message.post", map[string]any{"user": fakes.SlackOutsiderID, "text": text})
		if err != nil {
			t.Fatal(err)
		}
		if !r.Held() {
			t.Fatalf("slack.dm.message.post ran without asking: %d %s", r.Status, r.Raw)
		}
		// The approver's preview names the conversation the declared read found.
		a, err := env.S.Owner.Must(http.StatusOK, stack.Request{Method: "GET", Route: "/v1/approvals/{approval}",
			Params: map[string]string{"approval": r.Approval}})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(a.Body), "conversation "+fakes.SlackDM) {
			t.Errorf("the approval doesn't name the conversation %s: %s", fakes.SlackDM, a.Body)
		}
		checkApprovalLifecycle(t, env, app, sub.Id, r.Approval, "slack.dm.message.post")
		if !slices.ContainsFunc(env.S.Fakes.Slack.Messages(fakes.SlackDM), func(m fakes.SlackMessage) bool { return m.Text == text }) {
			t.Errorf("the message is not in the direct conversation %s", fakes.SlackDM)
		}

		// A user without a conversation: the post is refused before anything is held; opening one runs at once.
		_, err = app.Op(ctx, con, "slack.dm.message.post", map[string]any{"user": fakes.SlackBotUserID, "text": text})
		if err == nil || !strings.Contains(err.Error(), "404 not_found") {
			t.Errorf("a post to a user without a conversation: %v, want 404 not_found", err)
		}
		r, err = app.Op(ctx, con, "slack.dm.open", map[string]any{"user": fakes.SlackBotUserID})
		if err != nil {
			t.Fatal(err)
		}
		if r.Held() || r.Status != http.StatusOK {
			t.Errorf("slack.dm.open under trusted-writes: %d %s, want it run at once", r.Status, r.Raw)
		}
	})

	t.Run("mattermost", func(t *testing.T) {
		con := env.Conns["mattermost"].ID
		msg := fmt.Sprintf("dm-app-%d", time.Now().UnixNano())
		r, err := app.Op(ctx, con, "mattermost.dm.post.create", map[string]any{"user_id": fakes.MattermostOtherUserID, "message": msg})
		if err != nil {
			t.Fatal(err)
		}
		if !r.Held() {
			t.Fatalf("mattermost.dm.post.create ran without asking: %d %s", r.Status, r.Raw)
		}
		checkApprovalLifecycle(t, env, app, sub.Id, r.Approval, "mattermost.dm.post.create")
		if !slices.Contains(env.S.Fakes.Mattermost.ChannelPosts(fakes.MattermostDirect), msg) {
			t.Errorf("the message is not in the direct channel %s", fakes.MattermostDirect)
		}
	})
}
