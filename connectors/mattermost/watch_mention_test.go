package mattermost_test

import (
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/mattermost"
)

// nameCtx is a normaliser's context that knows the connection's username (kit.Connection.AccountName).
type nameCtx struct {
	kit.Ctx
	name string
}

func (c nameCtx) Connection() kit.Connection {
	return kit.Connection{ID: "con_mm", Connector: "mattermost", Account: "kelsouser00000000000000001", AccountName: c.name}
}

// mmPost is a post of the source's channel as Mattermost lists it.
func mmPost(id, message, typ string, at int64) map[string]any {
	return map[string]any{"id": id, "channel_id": sq, "user_id": "kelsoother0000000000000001", "message": message,
		"type": typ, "create_at": at, "update_at": at}
}

// The mention rule: @ and the username, case-insensitive, not inside an e-mail address or a longer name; trailing
// dots, hyphens and underscores still mention.
func TestMentionsByName(t *testing.T) {
	now := time.Now().UnixMilli()
	cases := map[string]bool{
		"@alex please look":         true,
		"hey @Alex.":                true,
		"(@alex_) done":             true,
		"cc @alex-":                 true,
		"@alex.kuz is someone else": false,
		"@alexx":                    false,
		"mail alex@alex.example":    false,
		"@channel lunch":            false,
		"alex without an at":        false,
	}
	posts, order := map[string]any{}, []string{}
	i := 0
	for msg := range cases {
		id := "kelsopost" + strconv.Itoa(10000000000000000+i)
		posts[id] = mmPost(id, msg, "", now+int64(i))
		order = append(order, id)
		i++
	}
	body, _ := json.Marshal(map[string]any{"order": order, "posts": posts})
	evs, err := mattermost.PostMentioned.Normalize(nameCtx{name: "Alex"}, kit.RawPage{Args: srcArgs, Status: 200, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, e := range evs {
		var p mattermost.Post
		if err := json.Unmarshal(e.Item, &p); err != nil {
			t.Fatal(err)
		}
		got[p.Message] = true
	}
	for msg, want := range cases {
		if got[msg] != want {
			t.Errorf("%q: mentioned %v, want %v", msg, got[msg], want)
		}
	}
	all, _ := mattermost.PostCreated.Normalize(nameCtx{name: "alex"}, kit.RawPage{Args: srcArgs, Status: 200, Body: body})
	if len(all) != len(cases) {
		t.Fatalf("mattermost.post.created keeps every post: %d", len(all))
	}
}

// A streamed post is matched by the same rule as a polled one; a system post never mentions; without the username
// the page is refused, never passed whole.
func TestNormalizeMentionStream(t *testing.T) {
	now := time.Now().UnixMilli()
	event := func(p map[string]any) []byte {
		pb, _ := json.Marshal(p)
		b, _ := json.Marshal(map[string]any{"event": "posted", "data": map[string]any{"post": string(pb),
			"mentions": `["kelsouser00000000000000001"]`}, "broadcast": map[string]any{"channel_id": sq}, "seq": 3})
		return b
	}
	ctx := nameCtx{name: "alex"}
	evs, err := mattermost.PostMentioned.Normalize(ctx, kit.RawPage{Args: srcArgs, Streamed: true,
		Body: event(mmPost("kelsopost00000000000000042", "@alex ping", "", now))})
	if err != nil || len(evs) != 1 || evs[0].Subject.ID != "kelsopost00000000000000042" {
		t.Fatalf("streamed mention: %v %+v", err, evs)
	}
	for _, p := range []map[string]any{
		mmPost("kelsopost00000000000000043", "@channel ping", "", now), // in Mattermost's mentions, not by name
		mmPost("kelsopost00000000000000044", "@alex joined the channel", "system_join_channel", now),
	} {
		if evs, err := mattermost.PostMentioned.Normalize(ctx, kit.RawPage{Args: srcArgs, Streamed: true, Body: event(p)}); err != nil || len(evs) != 0 {
			t.Errorf("%v: %v %+v", p["message"], err, evs)
		}
	}
	for _, c := range []kit.Ctx{nil, nameCtx{}, nameCtx{name: "not a name!"}} {
		if evs, err := mattermost.PostMentioned.Normalize(c, kit.RawPage{Args: srcArgs, Streamed: true,
			Body: event(mmPost("kelsopost00000000000000042", "@alex ping", "", now))}); !errors.Is(err, mattermost.ErrPage) || len(evs) != 0 {
			t.Errorf("ctx %v: %v %+v", c, err, evs)
		}
	}
	if got, err := mattermost.PostMentioned.Canonicalize(ctx, map[string]any{"channel_id": sq}); err != nil || got["channel_id"] != sq {
		t.Fatalf("canonicalize: %v %v", got, err)
	}
}
