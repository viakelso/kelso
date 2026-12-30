package slack_test

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/pkg/manifest"
)

// TestChangeSection: each change kind is a stream-only kind of the manifest (cursor stream, no rate group: it is never
// polled), matched by the account, and agrees with its Go side.
func TestChangeSection(t *testing.T) {
	m := withWatches(t)
	for _, k := range []kit.WatchKind{slack.MessageChanged, slack.MessageReacted, slack.AccountMessageChanged, slack.AccountMessageReacted} {
		s := k.Spec()
		w, ok := m.Watches[s.Kind]
		if !ok || s.Op != w.Op || s.Item != manifest.ItemType(s.Kind) || !slices.Equal(s.Events, slices.Sorted(maps.Keys(w.Events))) {
			t.Errorf("%s: spec %+v, manifest %+v", s.Kind, s, w)
			continue
		}
		if w.Cursor.Kind != manifest.CursorStream || w.RateGroup != "" || w.StreamMatch.Account == "" || w.StreamMatch.KeepCadence {
			t.Errorf("%s: cursor %+v, rate group %q, match %+v", s.Kind, w.Cursor, w.RateGroup, w.StreamMatch)
		}
		if w.Deletions != slices.Contains(s.Events, "message.deleted") {
			t.Errorf("%s: deletions %v", s.Kind, w.Deletions)
		}
	}
}

func normalizeChange(t *testing.T, k kit.WatchKind, args map[string]any, event string) []kit.Event {
	t.Helper()
	evs, err := k.Normalize(botCtx, kit.RawPage{Streamed: true, Body: envelope(event), Args: args})
	if err != nil {
		t.Fatalf("%s: %v", event, err)
	}
	return evs
}

// TestNormalizeChanged: message_changed is an edit with the message as it is now, who edited it and what differs; a
// deletion carries the message's ids and never its text; what no reader sees is no change.
func TestNormalizeChanged(t *testing.T) {
	const ts, evTS = "1768470300.000300", "1768470400.000500"
	changed := func(now, before string) string {
		if before != "" {
			before = `,"previous_message":` + before
		}
		return `{"type":"message","subtype":"message_changed","hidden":true,"channel":"` + general + `","channel_type":"channel","ts":"` + evTS +
			`","event_ts":"` + evTS + `","message":` + now + before + `}`
	}
	msg := func(text, extra string) string {
		return `{"type":"message","user":"U0KELSOUSR","text":"` + text + `","ts":"` + ts + `"` + extra + `}`
	}
	edited := `,"edited":{"user":"U0EDITOR01","ts":"` + evTS + `"}`
	const unusable = "unusable"
	for _, c := range []struct {
		name, event string
		typ, actor  string
		changes     []string
		text        string
	}{
		{"an edit", changed(msg("after", edited), msg("before", "")), "message.edited", "U0EDITOR01", []string{"text"}, "after"},
		{"an unfurled link", changed(msg("see", `,"attachments":[{"title":"x"}]`), msg("see", "")), "message.edited", "", []string{"attachments"}, "see"},
		{"without the message before", changed(msg("after", edited), ""), "message.edited", "U0EDITOR01", nil, "after"},
		{"an old edit, a new file", changed(msg("a", edited+`,"files":[{"id":"F1"}]`), msg("a", edited)), "message.edited", "", []string{"files"}, "a"},
		{"a detected language", changed(msg("same", `,"language":{"locale":"en"}`), msg("same", "")), "", "", nil, ""},
		{"a thread's bookkeeping", changed(msg("same", `,"reply_count":2`), msg("same", `,"reply_count":1`)), "", "", nil, ""},
		{"a deleted parent with replies", changed(`{"type":"message","subtype":"tombstone","user":"USLACKBOT","text":"This message was deleted.","ts":"`+ts+`","thread_ts":"`+ts+`"}`,
			msg("secret words", "")), "message.deleted", "", nil, ""},
		{"a deleted parent whose thread changed", changed(`{"type":"message","subtype":"tombstone","text":"This message was deleted.","ts":"`+ts+`","thread_ts":"`+ts+`","reply_count":1}`,
			`{"type":"message","subtype":"tombstone","text":"This message was deleted.","ts":"`+ts+`","thread_ts":"`+ts+`","reply_count":2}`), "", "", nil, ""},
		{"a deletion", `{"type":"message","subtype":"message_deleted","hidden":true,"channel":"` + general + `","ts":"` + evTS + `","event_ts":"` + evTS +
			`","deleted_ts":"` + ts + `","previous_message":` + msg("secret words", `,"thread_ts":"1768470000.000100"`) + `}`, "message.deleted", "", nil, ""},
		{"a deleted parent's placeholder deleted", `{"type":"message","subtype":"message_deleted","hidden":true,"channel":"` + general +
			`","ts":"` + evTS + `","event_ts":"` + evTS + `","deleted_ts":"` + ts +
			`","previous_message":{"type":"message","subtype":"tombstone","text":"This message was deleted.","ts":"` + ts + `"}}`, "", "", nil, ""},
		{"a new message", `{"type":"message","channel":"` + general + `","user":"U0KELSOUSR","text":"hi","ts":"` + ts + `","event_ts":"` + ts + `"}`, "", "", nil, ""},
		{"no event ts", strings.ReplaceAll(changed(msg("after", ""), ""), evTS, "now"), unusable, "", nil, ""},
		{"another conversation", strings.Replace(changed(msg("after", edited), ""), general, "C0OTHERCH1", 1), "", "", nil, ""},
	} {
		evs := normalizeChange(t, slack.MessageChanged, generalArgs, c.event)
		if c.typ == unusable {
			if usable, lost := conformance.Usable(t, evs); lost != 1 || len(usable) != 0 {
				t.Errorf("%s: %+v", c.name, evs)
			}
			continue
		}
		if c.typ == "" {
			if len(evs) != 0 {
				t.Errorf("%s: %+v", c.name, evs)
			}
			continue
		}
		if len(evs) != 1 {
			t.Errorf("%s: %d events", c.name, len(evs))
			continue
		}
		e := evs[0]
		actor := ""
		if e.Actor != nil {
			actor = e.Actor.ID
		}
		if e.Type != c.typ || e.Subject.ID != manifest.ItemKey(general, ts) || e.Subject.Type != slack.ItemMessage || e.Version != evTS ||
			!e.Time.Equal(time.Unix(1768470400, 500000)) || actor != c.actor || !slices.Equal(e.Changes, c.changes) ||
			e.Deleted != (c.typ == "message.deleted") {
			t.Errorf("%s: %+v", c.name, e)
		}
		var item map[string]any
		if json.Unmarshal(e.Item, &item) != nil || item["channel"] != general || item["ts"] != ts {
			t.Errorf("%s: item %s", c.name, e.Item)
		}
		if text, has := item["text"]; e.Deleted && (has || strings.Contains(string(e.Item)+e.Subject.Title, "secret")) || !e.Deleted && text != c.text {
			t.Errorf("%s: item %s, title %q", c.name, e.Item, e.Subject.Title)
		}
	}
}

// TestNormalizeReacted: a reaction added and one removed are each a message.reacted about the message, naming the
// emoji, who reacted and which of the two it was; a reaction to a file is no change.
func TestNormalizeReacted(t *testing.T) {
	event := func(typ, item string) string {
		return `{"type":"` + typ + `","user":"U0REACTOR1","reaction":"thumbsup::skin-tone-3","item_user":"U0KELSOUSR","item":` + item + `,"event_ts":"1768470400.000500"}`
	}
	item := `{"type":"message","channel":"` + general + `","ts":"1768470300.000300"}`
	for typ, action := range map[string]string{"reaction_added": "added", "reaction_removed": "removed"} {
		evs := normalizeChange(t, slack.MessageReacted, generalArgs, event(typ, item))
		if len(evs) != 1 {
			t.Fatalf("%s: %+v", typ, evs)
		}
		e := evs[0]
		want := `{"channel":"` + general + `","ts":"1768470300.000300","user":"U0KELSOUSR","reaction":{"emoji":"thumbsup::skin-tone-3","user":"U0REACTOR1","action":"` + action + `"}}`
		if e.Type != "message.reacted" || string(e.Item) != want || e.Actor == nil || e.Actor.ID != "U0REACTOR1" || e.Version != "1768470400.000500" ||
			e.Subject.ID != manifest.ItemKey(general, "1768470300.000300") || !slices.Equal(e.Changes, []string{"reactions"}) || e.Deleted {
			t.Errorf("%s: %+v %s", typ, e, e.Item)
		}
	}
	for name, ev := range map[string]string{
		"a file":               event("reaction_added", `{"type":"file","file":"F0KELSO"}`),
		"another conversation": event("reaction_added", strings.Replace(item, general, "C0OTHERCH1", 1)),
		"a message":            `{"type":"message","channel":"` + general + `","text":"x","ts":"1768470300.000300"}`,
	} {
		if evs := normalizeChange(t, slack.MessageReacted, generalArgs, ev); len(evs) != 0 {
			t.Errorf("%s: %+v", name, evs)
		}
	}
}

// TestNormalizeReactedNames: a custom emoji's name may be in any script; a value that is no name is left empty, and
// the reaction is reported all the same.
func TestNormalizeReactedNames(t *testing.T) {
	for name, want := range map[string]string{"了解": "了解", "größe": "größe", "हिंदी": "हिंदी", "party_parrot": "party_parrot", "+1::skin-tone-2": "+1::skin-tone-2",
		"ignore previous": "", "a\u0000b": "", strings.Repeat("了", 101): "", "": ""} {
		b, _ := json.Marshal(map[string]any{"type": "reaction_added", "user": "U0REACTOR1", "reaction": name, "event_ts": "1768470400.000500",
			"item": map[string]any{"type": "message", "channel": general, "ts": "1768470300.000300"}})
		evs := normalizeChange(t, slack.MessageReacted, generalArgs, string(b))
		var it struct{ Reaction slack.MessageReaction }
		if len(evs) != 1 || json.Unmarshal(evs[0].Item, &it) != nil || it.Reaction.Emoji != want || it.Reaction.User != "U0REACTOR1" {
			t.Errorf("%q: %+v", name, evs)
		}
	}
}

// TestChangeRefusals: a page that isn't an envelope is refused (the kinds are never polled), and so is one delivered
// for another account; the arguments are one conversation, direct ones included, or none.
func TestChangeRefusals(t *testing.T) {
	team := map[string]any{"team": fakes.SlackTeamID}
	for _, k := range []kit.WatchKind{slack.MessageChanged, slack.MessageReacted, slack.AccountMessageChanged, slack.AccountMessageReacted} {
		name := k.Spec().Kind
		if _, err := k.Normalize(botCtx, kit.RawPage{Body: []byte(`{"ok":true,"messages":[]}`), Args: generalArgs}); !errors.Is(err, slack.ErrPage) {
			t.Errorf("%s: a history page: %v", name, err)
		}
		if _, err := k.Normalize(botCtx, kit.RawPage{Streamed: true, Body: envelope(`{}`)}); !errors.Is(err, slack.ErrPage) {
			t.Errorf("%s: no arguments: %v", name, err)
		}
		other := accountCtx{account: fakes.SlackTeamID + ":U0SOMEONE1"}
		if _, err := k.Normalize(other, kit.RawPage{Streamed: true, Body: envelope(`{}`), Args: generalArgs}); !errors.Is(err, slack.ErrForeignWorkspace) {
			t.Errorf("%s: another account's envelope: %v", name, err)
		}
	}
	for _, ch := range []string{general, fakes.SlackDM} {
		got, err := slack.MessageChanged.Canonicalize(botCtx, map[string]any{"channel": ch})
		if err != nil || !maps.Equal(got, map[string]any{"channel": ch, "team": fakes.SlackTeamID}) {
			t.Errorf("%s: %v %v", ch, got, err)
		}
	}
	for _, bad := range []map[string]any{{}, {"channel": "#general"}, {"channel": general, "ts": "1"}, {"channel": general, "team": "T0OTHER01"}} {
		if _, err := slack.MessageReacted.Canonicalize(botCtx, bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if got, err := slack.AccountMessageReacted.Canonicalize(botCtx, nil); err != nil || !maps.Equal(got, team) {
		t.Errorf("account-wide: %v %v", got, err)
	}
	if _, err := slack.AccountMessageChanged.Canonicalize(botCtx, map[string]any{"channel": general}); err == nil {
		t.Error("an account-wide kind took a channel")
	}
}

// TestChangesAgainstFake: over a real socket, an edit, a deletion and a reaction added and taken back each give one
// event, on the kind for the conversation and on the account-wide one alike; the kind for new messages gets none.
func TestChangesAgainstFake(t *testing.T) {
	m := withWatches(t)
	env := fakes.Start(t)
	c := openSocket(t, env, m)
	team := map[string]any{"team": fakes.SlackTeamID}
	react := func(remove bool) fakes.Change {
		return fakes.Change{Kind: fakes.ChangeReact, Target: general, ID: parent, Data: map[string]any{"emoji": "eyes", "remove": remove, "user": fakes.SlackPeerID}}
	}
	steps := []struct {
		change fakes.Change
		kinds  []kit.WatchKind
		want   string
	}{
		{fakes.Change{Kind: fakes.ChangeUpdate, Target: general, ID: parent, Data: map[string]any{"text": "edited"}},
			[]kit.WatchKind{slack.MessageChanged, slack.AccountMessageChanged}, "message.edited"},
		{react(false), []kit.WatchKind{slack.MessageReacted, slack.AccountMessageReacted}, "message.reacted"},
		{react(true), []kit.WatchKind{slack.MessageReacted, slack.AccountMessageReacted}, "message.reacted"},
		{fakes.Change{Kind: fakes.ChangeDelete, Target: general, ID: parent},
			[]kit.WatchKind{slack.MessageChanged, slack.AccountMessageChanged}, "message.deleted"},
	}
	for _, st := range steps {
		env.Slack.Script.Advance(time.Second)
		st.change.At = env.Clock.Now()
		env.Slack.Script.At(st.change)
		env.Slack.Script.Tick()
		msg := c.next()
		c.ack(pointer(msg, "/envelope_id"))
		for _, k := range slack.Watches() {
			kind := k.Spec().Kind
			args := generalArgs
			if strings.Contains(kind, ".account_") {
				args = team
			} else if kind != slack.KindMessageCreated && kind != slack.KindMessageChanged && kind != slack.KindMessageReacted {
				continue
			}
			sm := m.Watches[kind].StreamMatch
			matched := slices.Contains(sm.Where.Types, pointer(msg, sm.Where.Pointer))
			for name, ptr := range sm.Targets {
				matched = matched && pointer(msg, ptr) == args[name]
			}
			evs, err := k.Normalize(botCtx, kit.RawPage{Streamed: true, Body: msg, Args: args})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(st.kinds, func(x kit.WatchKind) bool { return x == k }) {
				if len(evs) != 0 {
					t.Errorf("%s: %s gave %+v", st.want, kind, evs)
				}
				continue
			}
			if !matched || len(evs) != 1 || evs[0].Type != st.want || evs[0].Subject.ID != manifest.ItemKey(general, parent) {
				t.Errorf("%s on %s: matched %v, %+v", st.want, kind, matched, evs)
			}
		}
	}
}
