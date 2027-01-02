package conformance_test

import (
	"slices"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

// The ops each shipped sign-in can't run, by its scopes. An op missing here is offered to agents and fails at the
// service; one too many is hidden from people whose sign-in could run it.
func TestOpsASignInCannotRun(t *testing.T) {
	linearWrites := []string{"linear.comment.create", "linear.file.upload", "linear.issue.assignee.update", "linear.issue.create",
		"linear.issue.labels.update", "linear.issue.state.update", "linear.issue.update", "linear.reaction.create"}
	gitlabWrites := []string{
		"gitlab.file.put", "gitlab.issue.assignees.update", "gitlab.issue.close", "gitlab.issue.create",
		"gitlab.issue.labels.update", "gitlab.issue.note.create", "gitlab.issue.react", "gitlab.issue.reopen",
		"gitlab.issue.update", "gitlab.mr.approve", "gitlab.mr.assignees.update", "gitlab.mr.close",
		"gitlab.mr.labels.update", "gitlab.mr.merge", "gitlab.mr.note.create", "gitlab.mr.react",
		"gitlab.mr.reopen", "gitlab.mr.unapprove", "gitlab.todo.done", "gitlab.upload.create",
	}
	want := map[string][]string{
		// Slack's bot: no direct messages, no search (a person's token only), no read marker.
		"slack oauth_app": {"slack.conversation.mark", "slack.dm.get", "slack.dm.message.list", "slack.dm.open", "slack.search.messages"},
		"slack oauth_user_read": {"slack.conversation.mark", "slack.dm.message.post", "slack.dm.open", "slack.draft.create",
			"slack.draft.delete", "slack.draft.discard", "slack.draft.renew", "slack.draft.send", "slack.file.upload", "slack.files.upload",
			"slack.message.post", "slack.message.update", "slack.reaction.add", "slack.reaction.remove"},
		"slack oauth_user":           nil,
		"slack oauth_user_no_search": {"slack.search.messages"},
		"google oauth_app":           nil,
		"google oauth_calendar_send": {"google.draft.attach.create", "google.draft.create", "google.draft.delete", "google.draft.get",
			"google.draft.list", "google.draft.raw.get", "google.draft.send", "google.draft.update", "google.drive.file.get",
			"google.drive.file.search", "google.drive.file.text.get", "google.history.list",
			"google.label.list", "google.mail.attachment.download", "google.message.get", "google.message.labels.update",
			"google.message.list", "google.message.search", "google.message.trash", "google.message.untrash", "google.thread.get"},
		"google oauth_mail_files": {"google.calendar.event.create", "google.calendar.event.delete", "google.calendar.event.get",
			"google.calendar.event.list", "google.calendar.event.respond", "google.calendar.event.update", "google.calendar.list"},
		"github oauth_app":      nil,
		"linear oauth_app":      nil,
		"microsoft oauth_read":  nil,
		"linear oauth_app_read": linearWrites,
		"gitlab oauth_app":      nil,
		"gitlab oauth_app_read": gitlabWrites,
		"notion oauth_app":      nil, // Notion has no scopes
		// A sign-in started with the scope read alone (kelso connections oauth --scopes read).
		"linear read": linearWrites,
	}
	check := func(name string, m manifest.Manifest, scopes []string) {
		var got []string
		for _, o := range m.Ops {
			if !o.HeldBy(scopes) && !slices.Contains(got, o.ID) {
				got = append(got, o.ID)
			}
		}
		slices.Sort(got)
		w, ok := want[name]
		if !ok || !slices.Equal(got, w) {
			t.Errorf("%s can't run %q, want %q", name, got, w)
		}
		delete(want, name)
	}
	for _, f := range manifests.All() {
		m, err := manifest.Decode(f.JSON)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range m.Auth.Variants {
			if v.OAuth != nil {
				check(m.ID+" "+v.ID, m, v.OAuth.Scopes)
			}
		}
		if m.ID == "linear" {
			check("linear read", m, []string{"read"})
		}
	}
	for name := range want {
		t.Errorf("%s: no such sign-in", name)
	}
}
