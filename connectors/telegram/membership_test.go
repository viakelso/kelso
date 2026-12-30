package telegram_test

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/telegram"
	"viakelso.com/kelso/pkg/latency"
)

func membershipKind() kit.WatchKind { return telegram.Watches()[1] }

// TestMembershipKind: the account-wide kind is the manifest's, takes no arguments, follows the bot's membership in
// every chat through the long-poll stream, and its stream match passes only my_chat_member updates.
func TestMembershipKind(t *testing.T) {
	m := loadManifest(t)
	s := membershipKind().Spec()
	w, ok := m.Watches[s.Kind]
	if !ok || s.Kind != telegram.KindMembershipChanged || s.Op != w.Op || s.Item != telegram.ItemUpdate {
		t.Fatalf("spec %+v, manifest %+v", s, w)
	}
	if w.Stream != m.Streams[0].Kind || w.StreamMatch == nil || len(w.StreamMatch.Targets) != 0 || w.StreamMatch.Where == nil ||
		w.StreamMatch.Where.Pointer != "/my_chat_member/chat/type" {
		t.Errorf("stream %q, match %+v", w.Stream, w.StreamMatch)
	}
	if got := slices.Sorted(func(yield func(string) bool) {
		for e := range w.Events {
			if !yield(e) {
				return
			}
		}
	}); !slices.Equal(got, s.Events) || !slices.Equal(s.Events, []string{"membership.changed"}) {
		t.Errorf("events %v, manifest %v", s.Events, got)
	}
	if c, err := latency.ClassOf("membership.changed"); err != nil || c != latency.Activity {
		t.Errorf("membership.changed: class %v, %v", c, err)
	}
	if got, err := membershipKind().Canonicalize(nil, map[string]any{}); err != nil || len(got) != 0 {
		t.Errorf("Canonicalize({}) = %v, %v", got, err)
	}
	var ce *kit.CallError
	if _, err := membershipKind().Canonicalize(nil, map[string]any{"chat_id": 501}); !errorsAs(err, &ce) || ce.Code != problem.InvalidInput {
		t.Errorf("Canonicalize with a chat = %v, want invalid_input", err)
	}
}

// TestNormalizeMemberships: the membership kind turns my_chat_member updates into membership.changed events (the
// bot added, promoted, blocked in a private chat, removed from a channel, restricted while still a member) and
// skips messages, and marks unusable the changes it can't read (an unknown status, no chat, no date, a bad id). The per-chat kind
// never takes a membership change, with or without its chat's arguments.
func TestNormalizeMemberships(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("testdata", "pages", "memberships.json"))
	if err != nil {
		t.Fatal(err)
	}
	evs, err := membershipKind().Normalize(nil, kit.RawPage{Status: 200, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	evs, lost := conformance.Usable(t, evs)
	if lost != 5 {
		t.Errorf("%d unusable changes, want 5", lost)
	}
	var got []string
	for _, e := range evs {
		var c telegram.MembershipChange
		if err := json.Unmarshal(e.Item, &c); err != nil {
			t.Fatalf("item %s: %v", e.Item, err)
		}
		if e.Type != "membership.changed" || e.Subject.Type != telegram.ItemUpdate || e.Subject.ID != e.Version ||
			e.Version != strconv.FormatInt(c.UpdateID, 10) || e.Time.IsZero() {
			t.Errorf("event %+v", e)
		}
		got = append(got, strconv.FormatInt(c.Chat.ID, 10)+" "+c.Old+">"+c.New+" in="+strconv.FormatBool(c.In))
	}
	want := []string{
		"-1001000000042 left>member in=true",
		"-1001000000042 member>administrator in=true",
		"501 member>kicked in=false",
		"-1001000000077 administrator>left in=false",
		"-4000000099 member>restricted in=true",
	}
	if !slices.Equal(got, want) {
		t.Errorf("changes\n%v\nwant\n%v", got, want)
	}
	// A private chat's subject has no title: the user's name stays in the screened item.
	if len(evs) == len(want) && (evs[2].Subject.Title != "" || evs[0].Subject.Title != "Widgets Team" || evs[0].Actor == nil || evs[0].Actor.ID != "503") {
		t.Errorf("subjects %+v %+v", evs[0], evs[2])
	}
	testkit.GoldenJSON(t, "events/memberships", golden(evs))

	per, err := updateKind().Normalize(nil, kit.RawPage{Status: 200, Body: body})
	per, _ = conformance.Usable(t, per)
	if err != nil || len(per) != 1 || per[0].Type != "message.created" {
		t.Errorf("per-chat kind on memberships: %+v, %v; want only the message", per, err)
	}
	per, err = updateKind().Normalize(nil, kit.RawPage{Status: 200, Body: body, Args: map[string]any{"chat_id": int64(-1001000000042)}})
	per, _ = conformance.Usable(t, per)
	if err != nil || len(per) != 1 {
		t.Errorf("per-chat kind of the supergroup: %+v, %v; want only the message", per, err)
	}
	if _, err := membershipKind().Normalize(nil, kit.RawPage{Status: 409, Body: []byte(`{"ok":false}`)}); err == nil {
		t.Error("a failed answer gave events")
	}
}

// TestMembershipListPeeks: telegram.bot.membership.list returns the pending membership changes of every chat and
// nothing else, asks for every kind the stream asks for (so Telegram's remembered allowed_updates keep
// my_chat_member), and confirms nothing.
func TestMembershipListPeeks(t *testing.T) {
	env := fakes.Start(t)
	at := env.Clock.Now()
	env.Telegram.Script.At(
		fakes.Change{At: at, Kind: fakes.ChangeUpdate, Target: strconv.Itoa(fakes.TelegramForeign), Data: map[string]any{"bot_status": "member", "from": fakes.TelegramCarol}},
		fakes.Change{At: at, Kind: fakes.ChangeUpdate, Target: strconv.Itoa(fakes.TelegramGroup), Data: map[string]any{"bot_status": "left", "from": fakes.TelegramCarol}},
	)
	env.Clock.Advance(time.Second)
	before := env.Telegram.Pending()
	res, err := telegram.MembershipList.Invoke(newFakeCtx(t, env, "telegram.bot.membership.list"), []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	got := res.(telegram.MembershipChanges)
	if len(got.Items) != 2 || got.Items[0].Chat.ID != fakes.TelegramForeign || !got.Items[0].In || got.Items[0].New != "member" ||
		got.Items[1].Chat.ID != fakes.TelegramGroup || got.Items[1].In || got.Items[1].Old != "member" {
		t.Errorf("items %+v", got.Items)
	}
	allowed, _ := json.Marshal(telegram.StreamUpdates)
	for _, r := range env.Requests(fakes.HostTelegram) {
		q, err := url.ParseQuery(r.Query)
		if err == nil && strings.HasSuffix(r.Path, "/getUpdates") && (q.Get("allowed_updates") != string(allowed) || q.Has("offset")) {
			t.Errorf("request %s", r.Query)
		}
	}
	if after := env.Telegram.Pending(); !slices.Equal(after, before) {
		t.Errorf("pending %v → %v: the peek confirmed updates", before, after)
	}
}
