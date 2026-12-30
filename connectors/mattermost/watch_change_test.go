package mattermost_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/watch"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/mattermost"
	"viakelso.com/kelso/pkg/manifest"
)

const (
	postA = "kelsopost00000000000000301"
	postB = "kelsopost00000000000000302"
	postC = "kelsopost00000000000000303"
	postD = "kelsopost00000000000000304" // a reply to postC
)

// changeFake is a fake with posts A, B, C and D (a reply to C) of the watched channel, 10 minutes old.
func changeFake(t *testing.T) (*fakes.Env, time.Time) {
	t.Helper()
	env := fakes.Start(t)
	s := env.Mattermost.Script
	now := s.Clock().Now()
	for _, id := range []string{postA, postB, postC} {
		s.At(fakes.Change{At: now, Kind: fakes.ChangeMessage, Target: sq, ID: id, Data: map[string]any{"message": "text of " + id}})
	}
	s.At(fakes.Change{At: now, Kind: fakes.ChangeMessage, Target: sq, ID: postD, Data: map[string]any{"message": "a reply", "root_id": postC}})
	s.Advance(10 * time.Minute)
	return env, s.Clock().Now()
}

func react(at time.Time, id, emoji string, remove bool) fakes.Change {
	return fakes.Change{At: at, Kind: fakes.ChangeReact, Target: sq, ID: id, Data: map[string]any{"emoji": emoji, "remove": remove}}
}

func eventIDs(evs []kit.Event) []string {
	var out []string
	for _, e := range evs {
		out = append(out, e.Type+" "+e.Subject.ID+"@"+e.EventVersion())
	}
	return out
}

// TestChangesPolledAndPushed: an edit, a deletion and a reaction give the same event, id and item, over the WebSocket
// and from the since listing. The listing also has the replies a deleted root took along, which the server doesn't
// push, and doesn't have a reaction taken back, which only the WebSocket tells. A deleted post's text is in no item,
// and the copy Mattermost keeps of an edited post is no deletion.
func TestChangesPolledAndPushed(t *testing.T) {
	env, t0 := changeFake(t)
	sock, err := fakes.DialMattermost(env, fakes.MattermostToken, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sock.Close() }()
	if _, err := sock.Next(); err != nil { // hello
		t.Fatal(err)
	}
	s := env.Mattermost.Script
	s.At(
		fakes.Change{At: t0.Add(time.Second), Kind: fakes.ChangeUpdate, Target: sq, ID: postA, Data: map[string]any{"message": "edited"}},
		react(t0.Add(2*time.Second), postB, "eyes", false),
		react(t0.Add(3*time.Second), postB, "tada", false),
		react(t0.Add(4*time.Second), postB, "tada", true),
		fakes.Change{At: t0.Add(5 * time.Second), Kind: fakes.ChangeDelete, Target: sq, ID: postC},
	)
	s.Advance(10 * time.Second)
	k := mattermost.PostChanged
	var pushed []kit.Event
	for range 5 {
		frame, err := sock.Next()
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range []kit.WatchKind{k, mattermost.PostAccountChanged} {
			evs, err := x.Normalize(watchCtx(t), kit.RawPage{Streamed: true, Body: frame, Args: srcArgs})
			if err != nil || len(evs) != 1 {
				t.Fatalf("%s: %s: %v %+v", x.Spec().Kind, frame, err, evs)
			}
			if x == k {
				pushed = append(pushed, evs...)
			}
		}
		if evs, err := mattermost.PostCreated.Normalize(watchCtx(t), kit.RawPage{Streamed: true, Body: frame, Args: srcArgs}); err != nil || len(evs) != 0 {
			t.Errorf("mattermost.post.created: %v %+v", err, evs)
		}
	}
	req, err := newRequest("https://"+fakes.HostMattermost+"/api/v4/channels/"+sq+"/posts?since="+strconv.FormatInt(t0.UnixMilli(), 10), fakes.MattermostToken)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := env.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	polled, err := k.Normalize(watchCtx(t), kit.RawPage{Status: resp.StatusCode, Body: body, Args: srcArgs})
	if err != nil {
		t.Fatal(err)
	}

	p, l := eventIDs(pushed), eventIDs(polled)
	if len(p) != 5 || len(l) != 4 {
		t.Fatalf("pushed %v\npolled %v", p, l)
	}
	item := func(evs []kit.Event, ids []string, id string) string { return string(evs[slices.Index(ids, id)].Item) }
	for _, id := range []string{p[0], p[1], p[4]} { // the edit, the reaction kept, the root's deletion
		if !slices.Contains(l, id) {
			t.Errorf("pushed %s, polled %v", id, l)
		} else if a, b := item(pushed, p, id), item(polled, l, id); a != b {
			t.Errorf("%s: pushed %s, polled %s", id, a, b)
		}
	}
	for i, action := range map[int]string{2: "added", 3: "removed"} {
		var it struct{ Reaction mattermost.PostReaction }
		if json.Unmarshal(pushed[i].Item, &it) != nil || it.Reaction.Action != action || it.Reaction.EmojiName != "tada" ||
			pushed[i].Actor.ID != it.Reaction.UserID || slices.Contains(l, p[i]) {
			t.Errorf("%s: %s", p[i], pushed[i].Item)
		}
	}
	if !slices.ContainsFunc(l, func(id string) bool { return strings.HasPrefix(id, "message.deleted "+postD) }) {
		t.Errorf("the deleted root's reply is missing: %v", l)
	}
	for _, e := range append(pushed, polled...) {
		if e.Deleted != (e.Type == "message.deleted") || e.Deleted && strings.Contains(string(e.Item), "message") {
			t.Errorf("%+v %s", e, e.Item)
		}
	}
	if d := polled[slices.Index(l, p[4])]; !d.Time.Equal(t0.Add(5 * time.Second)) {
		t.Errorf("the polled deletion's time %v", d.Time)
	}
}

// TestReactionID: the id of a reaction's event depends on the post and the time alone, not on who reacted,
// with which emoji or whether it was added; the event says all three. Every variant is one its kind declares and shows.
func TestReactionID(t *testing.T) {
	frame := func(event, user, emoji string, at int64) []byte {
		r, err := json.Marshal(map[string]any{"user_id": user, "post_id": postA, "emoji_name": emoji, "create_at": at, "update_at": at, "channel_id": sq})
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(map[string]any{"event": event, "data": map[string]any{"reaction": string(r)}, "broadcast": map[string]any{"channel_id": sq}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	const ann, bob = "annaaaaaaaaaaaaaaaaaaaaaaa", "bobbbbbbbbbbbbbbbbbbbbbbbb"
	mf, err := manifests.Get("mattermost", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []kit.WatchKind{mattermost.PostChanged, mattermost.PostAccountChanged} {
		var got, items []string
		for _, f := range [][]byte{frame("reaction_added", ann, "eyes", 1000), frame("reaction_added", bob, "tada", 1000),
			frame("reaction_removed", ann, "eyes", 1000), frame("reaction_added", ann, "eyes", 1001)} {
			evs, err := k.Normalize(watchCtx(t), kit.RawPage{Streamed: true, Body: f, Args: srcArgs})
			if err != nil || len(evs) != 1 {
				t.Fatalf("%s: %v %+v", f, err, evs)
			}
			e := evs[0]
			if !m.Watches[k.Spec().Kind].IDVariantShown(e.Variant, e.Type, e.Changes) {
				t.Errorf("%s: variant %q is not declared or not shown", k.Spec().Kind, e.Variant)
			}
			got, items = append(got, e.Subject.Type+" "+e.Subject.ID+"@"+e.EventVersion()), append(items, string(e.Item))
		}
		if !strings.HasSuffix(got[0], " "+postA+"@1000#reaction") || got[1] != got[0] || got[2] != got[0] || got[3] == got[0] {
			t.Errorf("%s: ids are made of %q", k.Spec().Kind, got)
		}
		if items[0] == items[1] || items[0] == items[2] {
			t.Errorf("%s: the events don't say what happened: %q", k.Spec().Kind, items)
		}
	}
}

// TestChangesLongAfter: an edit or a reaction isn't announced again when the post is touched long after it.
func TestChangesLongAfter(t *testing.T) {
	now := time.Now().UnixMilli()
	old := now - time.Hour.Milliseconds()
	p := mmPost(postA, "hi", "", old)
	p["edit_at"], p["update_at"] = old, now
	p["metadata"] = map[string]any{"reactions": []map[string]any{
		{"user_id": fakes.MattermostUserID, "post_id": postA, "emoji_name": "eyes", "create_at": old, "update_at": old},
		{"user_id": fakes.MattermostUserID, "post_id": postA, "emoji_name": "TaDa", "create_at": old, "update_at": now}}}
	evs, err := mattermost.PostAccountChanged.Normalize(watchCtx(t), kit.RawPage{Body: accountPollPage(t, sq, p)})
	if err != nil || len(evs) != 1 || evs[0].EventVersion() != strconv.FormatInt(now, 10)+"#reaction" {
		t.Fatalf("%v %v", err, eventIDs(evs))
	}
}

// TestUnusableChanges: a change of the source's channel that can't be read, or has no usable id or time, is marked
// unusable, polled or pushed; one of another channel is none of the source's.
func TestUnusableChanges(t *testing.T) {
	now := time.Now().UnixMilli()
	bad := mmPost("not-an-id", "x", "", now)
	bad["edit_at"] = now
	push := func(event, field, value, channel string) kit.RawPage {
		b, err := json.Marshal(map[string]any{"event": event, "data": map[string]any{field: value}, "broadcast": map[string]any{"channel_id": channel}})
		if err != nil {
			t.Fatal(err)
		}
		return kit.RawPage{Streamed: true, Body: b, Args: srcArgs}
	}
	for name, c := range map[string]struct {
		page kit.RawPage
		lost int
	}{
		"polled, a bad id":        {kit.RawPage{Body: accountPollPage(t, sq, bad), Args: srcArgs}, 1},
		"an edit not readable":    {push("post_edited", "post", "{", sq), 1},
		"a deletion not readable": {push("post_deleted", "post", "7", sq), 1},
		"a reaction without time": {push("reaction_added", "reaction", `{"post_id":"`+postA+`","user_id":"`+fakes.MattermostUserID+`","emoji_name":"eyes"}`, sq), 1},
		"another channel's":       {push("post_edited", "post", "{", prv), 0},
	} {
		evs, err := mattermost.PostChanged.Normalize(watchCtx(t), c.page)
		usable, lost := conformance.Usable(t, evs)
		if err != nil || len(usable) != 0 || lost != c.lost {
			t.Errorf("%s: %+v, %d unusable, %v", name, usable, lost, err)
		}
	}
}

// TestChangeRefusals: a page of another channel, one without its source's channel, or a pushed change whose broadcast
// names another channel than the post's is refused.
func TestChangeRefusals(t *testing.T) {
	now := time.Now().UnixMilli()
	other := postIn(prv, postA, "x", now)
	if _, err := mattermost.PostChanged.Normalize(watchCtx(t), kit.RawPage{Body: accountPollPage(t, sq, other), Args: srcArgs}); !errors.Is(err, mattermost.ErrForeignChannel) {
		t.Errorf("a post of another channel: %v", err)
	}
	if _, err := mattermost.PostChanged.Normalize(watchCtx(t), kit.RawPage{Body: accountPollPage(t, sq)}); !errors.Is(err, mattermost.ErrPage) {
		t.Errorf("no arguments: %v", err)
	}
	if _, err := mattermost.PostAccountChanged.Normalize(watchCtx(t), kit.RawPage{Body: []byte(`{"order":[],"posts":{}}`)}); !errors.Is(err, mattermost.ErrPage) {
		t.Errorf("a fan-out page without its channel: %v", err)
	}
	b := strings.Replace(string(posted(t, other, "P")), `"posted"`, `"post_deleted"`, 1)
	for name, body := range map[string]string{
		"another channel's":  b,
		"a broadcast's lie":  strings.Replace(b, `"channel_id":"`+prv+`"},"data"`, `"channel_id":"`+sq+`"},"data"`, 1),
		"a reaction's other": `{"event":"reaction_added","data":{"reaction":"{\"post_id\":\"` + postA + `\",\"channel_id\":\"` + prv + `\"}"},"broadcast":{"channel_id":"` + sq + `"}}`,
	} {
		if evs, err := mattermost.PostChanged.Normalize(watchCtx(t), kit.RawPage{Streamed: true, Body: []byte(body), Args: srcArgs}); !errors.Is(err, mattermost.ErrForeignChannel) {
			t.Errorf("%s: %v %+v", name, err, evs)
		}
	}
	if _, err := mattermost.PostAccountChanged.Canonicalize(nil, map[string]any{"channel_id": sq}); err == nil {
		t.Error("the account-wide kind took a channel")
	}
}

// TestGenericWatchConformanceChanges: by polls alone, at the slowest pace the chat cap allows, each edit, deletion and
// added reaction arrives once within the cap. A new post, another channel's change and a reaction taken back give no
// event.
func TestGenericWatchConformanceChanges(t *testing.T) {
	env, t0 := changeFake(t)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	changes := []fakes.Change{
		{At: at(7), Kind: fakes.ChangeUpdate, Target: sq, ID: postA, Data: map[string]any{"message": "edited"}},
		react(at(20), postB, "eyes", false),
		{At: at(25), Kind: fakes.ChangeMessage, Target: prv, ID: "kelsopost00000000000000311", Data: map[string]any{"message": "not watched"}},
		{At: at(26), Kind: fakes.ChangeDelete, Target: prv, ID: "kelsopost00000000000000311"},
		{At: at(31), Kind: fakes.ChangeMessage, Target: sq, ID: "kelsopost00000000000000312", Data: map[string]any{"message": "new"}},
		{At: at(61), Kind: fakes.ChangeDelete, Target: sq, ID: postD},
		react(at(7*60), postB, "eyes", true),
	}
	types := map[fakes.ChangeKind]string{fakes.ChangeUpdate: "message.edited", fakes.ChangeDelete: "message.deleted", fakes.ChangeReact: "message.reacted"}
	rep := watch.Run(t, watch.Case{Manifest: loadManifest(t), Config: map[string]string{"host": fakes.HostMattermost},
		Kind: mattermost.KindPostChanged, Args: srcArgs,
		Client: env.Client(), Header: map[string]http.Header{"": {"Authorization": {"Bearer " + fakes.MattermostToken}}},
		Script: env.Mattermost.Script, Changes: changes, Prime: true,
		Expect: func(c fakes.Change) (watch.Event, bool) {
			typ, ok := types[c.Kind]
			return watch.Event{Type: typ, ID: c.ID}, ok && c.Target == sq && c.Data["remove"] != true
		},
		Normalize: func(_ string, p watch.RawPage) ([]watch.Event, error) {
			evs, err := mattermost.PostChanged.Normalize(watchCtx(t), kit.RawPage{Status: p.Status, Body: p.Body, Args: srcArgs})
			out := make([]watch.Event, 0, len(evs))
			for _, e := range evs {
				out = append(out, watch.Event{Type: e.Type, ID: e.Subject.ID})
			}
			return out, err
		}})
	if rep.Gaps != 0 || rep.Failures != 0 || rep.Events != 3 {
		t.Fatalf("report %+v", rep)
	}
}
