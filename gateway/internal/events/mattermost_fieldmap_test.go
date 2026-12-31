package events

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/mattermost"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// mattermostUsersPolicy withholds the user ids of the posts' events: a post's author and who reacted.
const mattermostUsersPolicy = `
version: 1
connections:
  con_aaaaaaaaaaaaaaaaaaaaaaaaaa: { shortcut: read-only }
masking:
  rules:
    - name: authors
      match: { op: "mattermost.*", path: "items[*].user_id" }
      action: withhold
    - name: reactors
      match: { op: "mattermost.*", path: "items[*].reaction.user_id" }
      action: withhold
`

// TestMattermostChangeFieldMap runs the change kinds' events through the intake's item wrapping and the shipped
// Mattermost field map, for the read op of either kind: the map names the author's and the reactor's id as a person's,
// and a rule on each path withholds it from the item and, with it, from the event's actor.
func TestMattermostChangeFieldMap(t *testing.T) {
	mf, err := manifests.Get(mattermost.ID, mattermost.Major)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	ix := policy.NewFieldMapIndex(&m)
	p, err := policy.ParseDocument([]byte(mattermostUsersPolicy), policy.WithFieldMaps(ix))
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := policy.Compile(p, policy.WithFieldMaps(ix))
	if err != nil {
		t.Fatal(err)
	}
	const user, post = fakes.MattermostOtherUserID, "kelsopost00000000000000321"
	frame := func(event, key string, v map[string]any) []byte {
		inner, _ := json.Marshal(v)
		b, _ := json.Marshal(map[string]any{"event": event, "data": map[string]any{key: string(inner)},
			"broadcast": map[string]any{"channel_id": fakes.MattermostTownSquare}})
		return b
	}
	at := int64(1768470300000)
	body := map[string]any{"id": post, "channel_id": fakes.MattermostTownSquare, "user_id": user, "message": "hi",
		"create_at": at, "update_at": at, "edit_at": at}
	reaction := map[string]any{"post_id": post, "user_id": user, "emoji_name": "tada", "create_at": at, "update_at": at}
	conn := core.ConnectionRef{ID: "con_chat", Label: "chat", Connector: "mattermost"}
	for _, k := range []kit.WatchKind{mattermost.PostChanged, mattermost.PostAccountChanged} {
		opID, _, _ := strings.Cut(k.Spec().Op, "@")
		fm := ix.FieldMap(opID)
		for _, c := range []struct {
			name, rule string
			frame      []byte
		}{
			{"an edit", "authors", frame("post_edited", "post", body)},
			{"a deletion", "authors", frame("post_deleted", "post", body)},
			{"a reaction added", "reactors", frame("reaction_added", "reaction", reaction)},
			{"a reaction removed", "reactors", frame("reaction_removed", "reaction", reaction)},
		} {
			args := map[string]any{"channel_id": fakes.MattermostTownSquare}
			evs, err := k.Normalize(nil, kit.RawPage{Status: 200, Streamed: true, Body: c.frame, Args: args})
			if err != nil || len(evs) != 1 {
				t.Fatalf("%s %s: %d events, %v", opID, c.name, len(evs), err)
			}
			doc, err := wrapItem("/items", evs[0].Item)
			if err != nil {
				t.Fatal(err)
			}
			r := compiled.ScreenContent(context.Background(), conn, screen.Op{ID: opID, Version: 1, PrincipalKind: "app"}, fm, nil, doc)
			item, err := unwrapItem("/items", r.Response.JSON)
			if err != nil {
				t.Fatal(err)
			}
			var acted []string
			for _, f := range r.Screening.Fields {
				for _, a := range f.Actions {
					acted = append(acted, a.Rule)
				}
			}
			if strings.Join(acted, " ") != c.rule || strings.Contains(string(item), user) || survived(evs[0], item).actor != "" {
				t.Errorf("%s %s: rules %v, item %s, actor %q", opID, c.name, acted, item, survived(evs[0], item).actor)
			}
		}
		person := map[string]bool{}
		for _, o := range m.Ops {
			if o.ID == opID && o.Content != nil {
				for path, kind := range o.Content.PII {
					person[path] = string(kind) == "person"
				}
			}
		}
		if !person["items[*].user_id"] || !person["items[*].reaction.user_id"] {
			t.Errorf("%s: person fields %v", opID, person)
		}
	}
}
