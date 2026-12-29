package mattermost_test

import (
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/mattermost"
)

// accountPollPage is a fan-out poll page of channel ch as the broker delivers it: the since listing with the channel
// it asked for written at "channel_id".
func accountPollPage(t *testing.T, ch string, posts ...map[string]any) []byte {
	t.Helper()
	byID, order := map[string]any{}, []string{}
	for _, p := range posts {
		byID[p["id"].(string)] = p
		order = append(order, p["id"].(string))
	}
	b, err := json.Marshal(map[string]any{"order": order, "posts": byID, "channel_id": ch})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// postIn is mmPost in channel ch.
func postIn(ch, id, message string, at int64) map[string]any {
	p := mmPost(id, message, "", at)
	p["channel_id"] = ch
	return p
}

// posted is a WebSocket "posted" event of p, broadcast on p's channel, with the channel's type.
func posted(t *testing.T, p map[string]any, channelType string) []byte {
	t.Helper()
	pb, _ := json.Marshal(p)
	b, err := json.Marshal(map[string]any{"event": "posted", "data": map[string]any{"post": string(pb), "channel_type": channelType},
		"broadcast": map[string]any{"channel_id": p["channel_id"]}, "seq": 7})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The DM kind keys a polled post by the channel the broker wrote, refuses a post of another channel, and keeps only
// direct and group messages from the stream; it takes no arguments.
func TestNormalizeDMCreated(t *testing.T) {
	now := time.Now().UnixMilli()
	dm := fakes.MattermostDirect
	ctx := nameCtx{name: "alex"}
	k := mattermost.PostDMCreated
	evs, err := k.Normalize(ctx, kit.RawPage{Status: 200, Body: accountPollPage(t, dm,
		postIn(dm, "kelsopost00000000000000051", "hi", now), postIn(dm, "kelsopost00000000000000052", "there", now+1))})
	if err != nil || len(evs) != 2 || evs[0].Subject.ID != "kelsopost00000000000000051" || evs[0].Subject.Type != mattermost.ItemPost {
		t.Fatalf("poll page: %v %+v", err, evs)
	}
	if _, err := k.Normalize(ctx, kit.RawPage{Status: 200, Body: accountPollPage(t, dm,
		postIn(sq, "kelsopost00000000000000053", "hi", now))}); !errors.Is(err, mattermost.ErrForeignChannel) {
		t.Errorf("a post of another channel than the one asked for: %v", err)
	}
	if _, err := k.Normalize(ctx, kit.RawPage{Status: 200, Body: []byte(`{"order":[],"posts":{}}`)}); !errors.Is(err, mattermost.ErrPage) {
		t.Errorf("a poll page without its channel: %v", err)
	}
	p := postIn(dm, "kelsopost00000000000000054", "ping", now)
	if evs, err := k.Normalize(ctx, kit.RawPage{Streamed: true, Body: posted(t, p, "D")}); err != nil || len(evs) != 1 ||
		evs[0].Subject.ID != "kelsopost00000000000000054" || evs[0].Version != strconv.FormatInt(now, 10) {
		t.Fatalf("streamed direct message: %v %+v", err, evs)
	}
	for _, typ := range []string{"O", "P", ""} {
		if evs, err := k.Normalize(ctx, kit.RawPage{Streamed: true, Body: posted(t, postIn(sq, "kelsopost00000000000000055", "x", now), typ)}); err != nil || len(evs) != 0 {
			t.Errorf("channel type %q: %v %+v", typ, err, evs)
		}
	}
	spoof := posted(t, p, "D")
	var ev map[string]any
	_ = json.Unmarshal(spoof, &ev)
	ev["broadcast"] = map[string]any{"channel_id": sq}
	spoof, _ = json.Marshal(ev)
	if _, err := k.Normalize(ctx, kit.RawPage{Streamed: true, Body: spoof}); !errors.Is(err, mattermost.ErrForeignChannel) {
		t.Errorf("a post broadcast on another channel: %v", err)
	}
	if got, err := k.Canonicalize(ctx, map[string]any{}); err != nil || len(got) != 0 {
		t.Errorf("canonical arguments %v %v", got, err)
	}
	if _, err := k.Canonicalize(ctx, map[string]any{"channel_id": dm}); err == nil {
		t.Error("an account-wide watch took a channel")
	}
	if in := k.(kit.WatchOpInput).OpInput(nil); in["channels"] != mattermost.AccountDirect || in["since"] != "0" {
		t.Errorf("op input %v", in)
	}
}

// The mention kind keeps the posts of any channel that mention the account by name, polled or streamed, and refuses a
// page when it doesn't know the name.
func TestNormalizeMentionCreated(t *testing.T) {
	now := time.Now().UnixMilli()
	ctx := nameCtx{name: "alex"}
	k := mattermost.PostMentionCreated
	evs, err := k.Normalize(ctx, kit.RawPage{Status: 200, Body: accountPollPage(t, sq,
		postIn(sq, "kelsopost00000000000000061", "@alex look", now), postIn(sq, "kelsopost00000000000000062", "@channel lunch", now+1))})
	if err != nil || len(evs) != 1 || evs[0].Subject.ID != "kelsopost00000000000000061" {
		t.Fatalf("poll page: %v %+v", err, evs)
	}
	for _, typ := range []string{"O", "D"} {
		evs, err := k.Normalize(ctx, kit.RawPage{Streamed: true, Body: posted(t, postIn(sq, "kelsopost00000000000000063", "hey @Alex", now), typ)})
		if err != nil || len(evs) != 1 {
			t.Errorf("streamed mention in a %s channel: %v %+v", typ, err, evs)
		}
	}
	if _, err := k.Normalize(nameCtx{}, kit.RawPage{Status: 200, Body: accountPollPage(t, sq,
		postIn(sq, "kelsopost00000000000000061", "@alex look", now))}); !errors.Is(err, mattermost.ErrPage) {
		t.Errorf("without the account's name: %v", err)
	}
	if in := k.(kit.WatchOpInput).OpInput(nil); in["channels"] != mattermost.AccountAll {
		t.Errorf("op input %v", in)
	}
}
