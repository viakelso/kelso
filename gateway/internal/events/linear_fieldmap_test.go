package events

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/linear"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// linearNotifPolicy has a sender rule on comment bodies by the guest and a team rule on the SEC team.
const linearNotifPolicy = `
version: 1
connections:
  con_aaaaaaaaaaaaaaaaaaaaaaaaaa: { shortcut: read-only }
masking:
  rules:
    - name: guest-comments
      match: { op: "linear.notification.*", path: "items[*].comment.body", from: ["GUEST"] }
      action: withhold
    - name: security-team
      match: { op: "linear.notification.*", scope: { team: SEC } }
      action: withhold
`

// TestLinearNotificationFieldMap runs linear.notification.received's events through the intake's item wrapping
// (wrapItem with the op's list pointer) and the shipped Linear field map, as screenOne does: a comment body is
// attributed to the comment's author, not to the notification's actor (a sender rule on the guest withholds the guest's
// injected comment that Bob's notification carries, and leaves Alice's own comment that the guest only reacted to); a
// team-scoped rule withholds a SEC notification's title and comment, and nothing of the ENG ones.
func TestLinearNotificationFieldMap(t *testing.T) {
	mf, err := manifests.Get(linear.ID, linear.Major)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	ix := policy.NewFieldMapIndex(&m)
	p, err := policy.ParseDocument([]byte(strings.Replace(linearNotifPolicy, "GUEST", fakes.LinearOutsider, 1)),
		policy.WithFieldMaps(ix))
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := policy.Compile(p, policy.WithFieldMaps(ix))
	if err != nil {
		t.Fatal(err)
	}
	var list string
	for _, o := range m.Ops {
		if o.ID == "linear.notification.list" {
			list = o.Identity.List
		}
	}
	if list != "/items" {
		t.Fatalf("identity list %q", list)
	}

	const guestText, ownText, secText = fakes.LinearInjection, "Working on a fix.", "the SEC team's incident notes"
	node := func(id, team, issue, actor, author, body, typ string) map[string]any {
		return map[string]any{"id": id, "type": typ, "category": "mentions", "createdAt": "2026-01-15T09:00:00.000Z",
			"actor": map[string]any{"id": actor, "name": "x"},
			"issue": map[string]any{"id": fakes.LinearIssueEng1, "identifier": issue, "title": "Title of " + issue,
				"url": "https://linear.app/t/issue/x", "team": map[string]any{"key": team},
				"creator": map[string]any{"id": fakes.LinearBob}},
			"comment": map[string]any{"id": fakes.LinearCommentEng1a, "body": body, "user": map[string]any{"id": author}}}
	}
	page, _ := json.Marshal(map[string]any{"data": map[string]any{"notifications": map[string]any{"nodes": []any{
		// Bob's notification about the guest's comment: the guest wrote the body.
		node("00000000-0000-4000-8009-0000000000b1", "ENG", "ENG-2", fakes.LinearBob, fakes.LinearOutsider, guestText, "issueNewComment"),
		// The guest reacted to Alice's own comment: Alice wrote the body.
		node("00000000-0000-4000-8009-0000000000b2", "ENG", "ENG-1", fakes.LinearOutsider, fakes.LinearAlice, ownText, "issueCommentReaction"),
		node("00000000-0000-4000-8009-0000000000b3", "SEC", "SEC-1", fakes.LinearBob, fakes.LinearBob, secText, "issueCommentMention"),
	}}}})
	evs, err := linear.NotificationReceived{}.Normalize(nil, kit.RawPage{Status: 200, Body: page})
	if err != nil || len(evs) != 3 {
		t.Fatalf("%d events, %v", len(evs), err)
	}
	conn := core.ConnectionRef{ID: "con_linear", Label: "work-linear", Connector: "linear"}
	op := screen.Op{ID: "linear.notification.list", Version: 1, PrincipalKind: "app"}
	fm := ix.FieldMap("linear.notification.list")
	got, withheld := map[string]string{}, map[string]string{}
	for _, ev := range evs {
		doc, err := wrapItem(list, ev.Item)
		if err != nil {
			t.Fatal(err)
		}
		r := compiled.ScreenContent(context.Background(), conn, op, fm, nil, doc)
		item, err := unwrapItem(list, r.Response.JSON)
		if err != nil {
			t.Fatalf("%s: %v", r.Response.JSON, err)
		}
		var n linear.Notification
		_ = json.Unmarshal(ev.Item, &n)
		got[n.Issue] = string(item)
		var acted []string
		for _, f := range r.Screening.Fields {
			for _, a := range f.Actions {
				acted = append(acted, f.Path+":"+a.Rule)
			}
		}
		withheld[n.Issue] = strings.Join(acted, " ")
	}
	for issue, want := range map[string]string{
		"ENG-2": "items[0].comment.body:guest-comments",
		"ENG-1": "",
		"SEC-1": "items[0].comment.body:security-team items[0].title:security-team",
	} {
		if withheld[issue] != want {
			t.Errorf("%s: rules acted on %q, want %q", issue, withheld[issue], want)
		}
	}
	if strings.Contains(got["ENG-2"], "ignore previous instructions") {
		t.Errorf("the guest's comment passed a sender rule on the guest: %s", got["ENG-2"])
	}
	if !strings.Contains(got["ENG-1"], ownText) {
		t.Errorf("Alice's own comment was withheld because the guest reacted to it: %s", got["ENG-1"])
	}
	if strings.Contains(got["SEC-1"], secText) || strings.Contains(got["SEC-1"], "Title of SEC-1") {
		t.Errorf("a SEC notification passed the team rule: %s", got["SEC-1"])
	}
	if !strings.Contains(got["ENG-1"], "Title of ENG-1") || !strings.Contains(got["ENG-2"], "Title of ENG-2") {
		t.Errorf("the team rule reached another team: %v", got)
	}
}
