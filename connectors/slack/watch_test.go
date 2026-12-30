package slack_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/latency"
	"viakelso.com/kelso/conformance/watch"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/pkg/eventref"
	pkglatency "viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/manifest"
)

// generalArgs are the canonical arguments of a watch on #general.
var generalArgs = map[string]any{"channel": general, "team": fakes.SlackTeamID}

// slackAccount is the fake connection's pinned account, as the broker's account check stores it.
var slackAccount = fakes.SlackTeamID + ":" + fakes.SlackUserID

// botCtx is the bot connection's context: a streamed message is a channel source's only when its authorization
// names the connection's account.
var botCtx = accountCtx{account: fakes.SlackTeamID + ":" + fakes.SlackBotUserID}

// withWatches is the manifest, whose watches section has the one kind.
func withWatches(t testing.TB) manifest.Manifest {
	t.Helper()
	m := loadManifest(t)
	if len(m.Watches) == 0 {
		t.Fatal("the manifest has no watches section")
	}
	return m
}

// TestWatchSection: the manifest with the watch section enabled passes the manifest lint (request a route of the
// read op, identity, scope argument, cursor, pages, cadence, events and their classes, stream, rate group) and the
// kit's lint; the kind's Spec agrees with it; the cap is the chat class's 30 s and the cadence never exceeds it;
// sources_at_cap fits the history group's poll share at the cap, and one more source would not.
func TestWatchSection(t *testing.T) {
	m := withWatches(t)
	for _, f := range manifest.Lint(m) {
		t.Errorf("lint: %v", f)
	}
	for _, p := range conformance.LintManifest(m) {
		t.Errorf("kit lint: %s", p)
	}
	w, ok := m.Watches[slack.KindMessageCreated]
	if !ok || len(m.Watches) != len(slack.Watches()) {
		t.Fatalf("watches = %v", m.Watches)
	}
	s := slack.MessageCreated.Spec()
	if s.Kind != slack.KindMessageCreated || s.Op != w.Op || s.Item != slack.ItemMessage ||
		s.Item != manifest.ItemType(s.Kind) {
		t.Errorf("spec %+v against manifest %+v", s, w)
	}
	var events []string
	for e := range w.Events {
		events = append(events, e)
	}
	slices.Sort(events)
	if !slices.Equal(events, s.Events) {
		t.Errorf("events: spec %v, manifest %v", s.Events, events)
	}
	for _, o := range m.Ops {
		if manifest.OpRef(o) == w.Op && (o.Identity == nil || o.Identity.Type != s.Item || o.Identity.Scope != "channel") {
			t.Errorf("%s identity %+v", w.Op, o.Identity)
		}
	}
	capS, ok := manifest.KindCap(w)
	if !ok || capS != 30*time.Second || time.Duration(w.Cadence.MaxS)*time.Second > capS {
		t.Errorf("cap %v, cadence %+v", capS, w.Cadence)
	}
	if !manifest.SourcesAtCapFits(m, "history") {
		t.Error("sources_at_cap does not fit the history group's poll share")
	}
	g := m.RateGroups["history"]
	g.SourcesAtCap++
	m.RateGroups["history"] = g
	if manifest.SourcesAtCapFits(m, "history") {
		t.Error("sources_at_cap is not the most that fits; raise it or explain the margin")
	}
	if len(m.Streams) != 1 || m.Streams[0].Kind != w.Stream || m.Streams[0].Slot != "stream" ||
		m.Streams[0].Targets["channel"] != "/payload/event/channel" || m.Streams[0].Ack != "/envelope_id" ||
		m.Streams[0].Targets["team"] != "/payload/authorizations/0/team_id" || len(m.Streams[0].Targets) != 2 {
		t.Errorf("streams = %+v", m.Streams)
	}
}

// TestWatchRegistered: the connector registers the manifest's watch kinds; slack.message.created's cursor: render unix
// from start_s 300 with an exclusive since (conversations.history's oldest excludes its value).
func TestWatchRegistered(t *testing.T) {
	ws := slack.Connector().Watches
	if ws[0] != slack.MessageCreated || !slices.Equal(ws, slack.Watches()) {
		t.Fatalf("registered watches %v", ws)
	}
	c := loadManifest(t).Watches[slack.KindMessageCreated].Cursor
	if c.Render != manifest.RenderUnix || c.StartS != 300 || !c.Exclusive {
		t.Fatalf("cursor %+v", c)
	}
}

// goldenEvent is an event as the normaliser goldens show it.
type goldenEvent struct {
	Type    string          `json:"type"`
	Subject kit.Subject     `json:"subject"`
	Version string          `json:"version"`
	Time    string          `json:"time"`
	Actor   *kit.Actor      `json:"actor,omitempty"`
	Changes []string        `json:"changes,omitempty"`
	Deleted bool            `json:"deleted,omitempty"`
	Item    json.RawMessage `json:"item"`
	ID      string          `json:"id"` // the event id the gateway derives on connection con_slack
}

func goldenEvents(t testing.TB, evs []kit.Event) []goldenEvent {
	t.Helper()
	out := make([]goldenEvent, 0, len(evs))
	for _, e := range evs {
		id, err := eventref.EventID(eventref.Item{Connection: "con_slack", Type: e.Subject.Type, ID: e.Subject.ID, Version: e.Version})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, goldenEvent{Type: e.Type, Subject: e.Subject, Version: e.Version, Actor: e.Actor,
			Time: e.Time.Format(time.RFC3339Nano), Changes: e.Changes, Deleted: e.Deleted, Item: e.Item, ID: id})
	}
	return out
}

// checkEvents holds for every event: the kind's one type, in the latency vocabulary; the item type; a subject id
// that is the channel's item key of the version (the ts); a time equal to the ts; a single-line title; an item that
// is a JSON object with the ts; no deletion.
func checkEvents(t testing.TB, channel string, evs []kit.Event) {
	t.Helper()
	for _, e := range evs {
		if e.Type != "message.created" || e.Subject.Type != slack.ItemMessage || e.Deleted {
			t.Errorf("event %+v", e)
		}
		if _, err := pkglatency.ClassOf(e.Type); err != nil {
			t.Error(err)
		}
		if e.Subject.ID != manifest.ItemKey(channel, e.Version) {
			t.Errorf("subject id %q, version %q", e.Subject.ID, e.Version)
		}
		if strings.ContainsAny(e.Subject.Title, "\n\r\u2028\u2029") || len([]rune(e.Subject.Title)) > 81 {
			t.Errorf("title %q", e.Subject.Title)
		}
		sec, frac, _ := strings.Cut(e.Version, ".")
		ns, _ := strconv.Atoi((frac + "000000000")[:9])
		if n, _ := strconv.ParseInt(sec, 10, 64); e.Time.Unix() != n || e.Time.Nanosecond() != ns {
			t.Errorf("time %v for ts %s", e.Time, e.Version)
		}
		var item map[string]any
		if err := json.Unmarshal(e.Item, &item); err != nil || item["ts"] != e.Version {
			t.Errorf("item %s", e.Item)
		}
	}
}

func readPage(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "pages", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestNormalizeHistory: a history page (newest first) gives events oldest first: a plain message, the injection
// (an edited message is still its creation, keyed by its ts), a bot message with the bot as actor, a reply also
// sent to the channel, a channel join and a subtype nobody knows kept with "subtype" in changes; a deletion marker
// is skipped, and messages without a usable ts are unusable.
func TestNormalizeHistory(t *testing.T) {
	evs, err := slack.MessageCreated.Normalize(botCtx, kit.RawPage{Status: 200, Body: readPage(t, "history.json"), Args: generalArgs})
	if err != nil {
		t.Fatal(err)
	}
	evs, lost := conformance.Usable(t, evs)
	checkEvents(t, general, evs)
	if len(evs) != 6 || lost != 2 {
		t.Errorf("%d events, want 6, and %d unusable messages, want 2", len(evs), lost)
	}
	if !slices.IsSortedFunc(evs, func(a, b kit.Event) int { return a.Time.Compare(b.Time) }) {
		t.Error("events not oldest first")
	}
	var changed int
	for _, e := range evs {
		if slices.Equal(e.Changes, []string{"subtype"}) {
			changed++
		}
	}
	if changed != 2 {
		t.Errorf("%d events with subtype in changes, want 2 (channel_join and the unknown subtype)", changed)
	}
	testkit.GoldenJSON(t, "events/history", goldenEvents(t, evs))
}

// TestNormalizeEnvelopes: socket-mode envelopes one by one, as the broker batches them (each a streamed page):
// new messages and thread replies are events; hello, disconnect, edits, deletions and other event types are not;
// a message for another channel than the source's is dropped (the broker filtered it already). A streamed page
// without the source's arguments is ErrPage (never keyed by the envelope's own channel), and an envelope of another
// workspace, or without a well-formed app id, is ErrForeignWorkspace.
func TestNormalizeEnvelopes(t *testing.T) {
	var envs []json.RawMessage
	if err := json.Unmarshal(readPage(t, "envelopes.json"), &envs); err != nil {
		t.Fatal(err)
	}
	var all []kit.Event
	for _, env := range envs {
		evs, err := slack.MessageCreated.Normalize(botCtx, kit.RawPage{Streamed: true, Body: env, Args: generalArgs})
		if err != nil {
			t.Fatalf("%s: %v", env, err)
		}
		all = append(all, evs...)
	}
	checkEvents(t, general, all)
	if len(all) != 3 {
		t.Errorf("%d events, want 3 (message, thread reply, bot message)", len(all))
	}
	for _, args := range []map[string]any{nil, {"channel": general}, {"team": fakes.SlackTeamID},
		{"channel": "D0KELSODM1", "team": fakes.SlackTeamID}, {"channel": general, "team": "acme"}} {
		evs, err := slack.MessageCreated.Normalize(botCtx, kit.RawPage{Streamed: true, Body: envs[1], Args: args})
		if !errors.Is(err, slack.ErrPage) || len(evs) != 0 {
			t.Errorf("args %v: %v %+v", args, err, evs)
		}
	}
	var foreign []json.RawMessage
	if err := json.Unmarshal(readPage(t, "foreign.json"), &foreign); err != nil {
		t.Fatal(err)
	}
	for _, env := range foreign {
		evs, err := slack.MessageCreated.Normalize(botCtx, kit.RawPage{Streamed: true, Body: env, Args: generalArgs})
		if !errors.Is(err, slack.ErrForeignWorkspace) || len(evs) != 0 {
			t.Errorf("%s: %v %+v", env, err, evs)
		}
		if err != nil && strings.Contains(err.Error(), "U0STRANGER") {
			t.Errorf("the error quotes the envelope: %v", err)
		}
	}
	// The app's socket is shared (1.10.0): an envelope Slack named another installation of the workspace for (a
	// user's sign-in to the same app) is foreign to the bot's source, a streamed page without the connection's
	// account (or with another workspace's) is ErrPage, and a message in a direct conversation is never a channel
	// source's, whatever channel id it names.
	peer := strings.Replace(string(envs[1]), `"user_id": "U0KELSOBOT"`, `"user_id": "`+fakes.SlackPeerID+`"`, 1)
	if evs, err := slack.MessageCreated.Normalize(botCtx, kit.RawPage{Streamed: true, Body: []byte(peer), Args: generalArgs}); !errors.Is(err, slack.ErrForeignWorkspace) || len(evs) != 0 {
		t.Errorf("named for a peer: %v %+v", err, evs)
	}
	for _, ctx := range []kit.Ctx{nil, accountCtx{}, accountCtx{account: "T0OTHERWS1:U0KELSOBOT"}, accountCtx{account: fakes.SlackTeamID}} {
		if evs, err := slack.MessageCreated.Normalize(ctx, kit.RawPage{Streamed: true, Body: envs[1], Args: generalArgs}); !errors.Is(err, slack.ErrPage) || len(evs) != 0 {
			t.Errorf("ctx %v: %v %+v", ctx, err, evs)
		}
	}
	for _, ct := range []string{"im", "mpim", "app_home", ""} {
		env := strings.Replace(string(envs[1]), `"channel_type": "channel"`, `"channel_type": "`+ct+`"`, 1)
		if evs, err := slack.MessageCreated.Normalize(botCtx, kit.RawPage{Streamed: true, Body: []byte(env), Args: generalArgs}); err != nil || len(evs) != 0 {
			t.Errorf("channel_type %q: %v %+v", ct, err, evs)
		}
	}
	testkit.GoldenJSON(t, "events/envelopes", goldenEvents(t, all))
}

// TestNormalizeSlackConnect: in a channel shared with another organisation, payload.team_id is the host
// workspace; an envelope delivered for the connection's installation (an authorization naming its team and user, as
// an array or a single object) is the source's, keyed by its channel like any other. One without authorizations is
// foreign whatever its context_team_id says (1.10.0: the app's socket is shared, so only the authorization names
// whose message it is). An
// envelope of the shared channel delivered for another installation is foreign even when its team_id or
// context_team_id is the connected workspace (testdata/pages/foreign.json: one app installed in two workspaces). Pages not marked as
// streamed are recognised as envelopes by their shape, since the batch wire doesn't mark them.
func TestNormalizeSlackConnect(t *testing.T) {
	var envs []json.RawMessage
	if err := json.Unmarshal(readPage(t, "connect.json"), &envs); err != nil {
		t.Fatal(err)
	}
	for _, streamed := range []bool{true, false} {
		var all []kit.Event
		for i, env := range envs {
			evs, err := slack.MessageCreated.Normalize(botCtx, kit.RawPage{Status: 200, Streamed: streamed, Body: env, Args: generalArgs})
			if i == 1 {
				if !errors.Is(err, slack.ErrForeignWorkspace) || len(evs) != 0 {
					t.Errorf("streamed %v, no authorizations: %v %+v", streamed, err, evs)
				}
				continue
			}
			if err != nil || len(evs) != 1 {
				t.Fatalf("streamed %v, %s: %v %+v", streamed, env, err, evs)
			}
			all = append(all, evs...)
		}
		checkEvents(t, general, all)
		if !strings.Contains(string(all[0].Item), "U0PARTNER1") {
			t.Errorf("event %+v", all[0])
		}
	}
	// The broker's team target (the first authorization's team_id) passes the shared-channel envelope delivered for
	// the connected workspace and drops those without an authorizations array (they reach Normalize only on a
	// broker that doesn't filter), and every envelope delivered for another installation.
	ptr := withWatches(t).Streams[0].Targets["team"]
	for i, want := range []bool{true, false, false} {
		if got := pointer(envs[i], ptr) == fakes.SlackTeamID; got != want {
			t.Errorf("connect envelope %d: target passes %v", i, got)
		}
	}
	var foreign []json.RawMessage
	if err := json.Unmarshal(readPage(t, "foreign.json"), &foreign); err != nil {
		t.Fatal(err)
	}
	for _, env := range foreign {
		if pointer(env, ptr) == fakes.SlackTeamID {
			t.Errorf("%s passes the team target", env)
		}
	}
}

// TestNormalizePages: a 304 is no change; a failed status, a body that is not JSON, ok:false, or a poll page without
// the source's channel (or with an invalid one) is ErrPage; an empty history is no events.
func TestNormalizePages(t *testing.T) {
	k := slack.MessageCreated
	for _, tc := range []struct {
		name string
		page kit.RawPage
		err  bool
	}{
		{"not modified", kit.RawPage{Status: 304, Args: generalArgs}, false},
		{"empty", kit.RawPage{Status: 200, Body: []byte(`{"ok":true,"messages":[]}`), Args: generalArgs}, false},
		{"server error", kit.RawPage{Status: 500, Body: []byte(`{"ok":true,"messages":[]}`), Args: generalArgs}, true},
		{"not json", kit.RawPage{Status: 200, Body: []byte(`<html>`), Args: generalArgs}, true},
		{"ok false", kit.RawPage{Status: 200, Body: []byte(`{"ok":false,"error":"ratelimited"}`), Args: generalArgs}, true},
		{"no channel", kit.RawPage{Status: 200, Body: []byte(`{"ok":true,"messages":[]}`)}, true},
		{"no team", kit.RawPage{Status: 200, Body: []byte(`{"ok":true,"messages":[]}`), Args: map[string]any{"channel": general}}, true},
		{"stream no args", kit.RawPage{Streamed: true, Body: []byte(`{"type":"hello"}`)}, true},
		{"bad channel", kit.RawPage{Status: 200, Body: []byte(`{"ok":true,"messages":[]}`), Args: map[string]any{"channel": "#general", "team": fakes.SlackTeamID}}, true},
		{"stream not json", kit.RawPage{Streamed: true, Body: []byte(`]`), Args: generalArgs}, true},
		{"stream other type", kit.RawPage{Streamed: true, Body: []byte(`{"type":"slash_commands","payload":{"event":{"type":"message"}}}`), Args: generalArgs}, false},
	} {
		evs, err := k.Normalize(botCtx, tc.page)
		if (err != nil) != tc.err || len(evs) != 0 {
			t.Errorf("%s: %v, %d events", tc.name, err, len(evs))
		}
		if err != nil && !errors.Is(err, slack.ErrPage) {
			t.Errorf("%s: %v is not ErrPage", tc.name, err)
		}
	}
}

// TestItemIdentityAgrees (23 Taint): the ids the poll spec's item pointers find on a history page, keyed by the
// watch's channel, are the events' subject ids; and slack.message.list's identity on the op's output for the same
// fake answer gives the same keys, so a message named after an event and the same message read through the op have
// one item reference.
func TestItemIdentityAgrees(t *testing.T) {
	m := withWatches(t)
	w := m.Watches[slack.KindMessageCreated]
	body := readPage(t, "history.json")
	ids, err := manifest.ItemIDs(body, w.Item.List, w.Item.ID)
	if err != nil {
		t.Fatal(err)
	}
	evs, err := slack.MessageCreated.Normalize(botCtx, kit.RawPage{Status: 200, Body: body, Args: generalArgs})
	if err != nil {
		t.Fatal(err)
	}
	evs, _ = conformance.Usable(t, evs)
	keys := map[string]bool{}
	for _, id := range ids {
		if id != "" {
			keys[manifest.ItemKey(general, id)] = true
		}
	}
	for _, e := range evs {
		if !keys[e.Subject.ID] {
			t.Errorf("event subject %q is not an item the poll spec finds", e.Subject.ID)
		}
	}

	// The op's output for #general, from the fake.
	wd := newWorld(t, fakes.SlackUserToken)
	out, _, err := wd.invoke("slack.message.list", `{"channel":"`+general+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out)
	var op manifest.Op
	for _, o := range m.Ops {
		if manifest.OpRef(o) == w.Op {
			op = o
		}
	}
	opIDs, err := manifest.ItemIDs(b, op.Identity.List, op.Identity.ID)
	if err != nil || len(opIDs) == 0 {
		t.Fatalf("op ids %v %v", opIDs, err)
	}
	if out["channel"] != general {
		t.Fatalf("the op's output names channel %v, the identity's scope", out["channel"])
	}
	for _, id := range opIDs {
		ref, err := eventref.ItemRef(eventref.Item{Connection: "con_slack", Type: op.Identity.Type, ID: manifest.ItemKey(general, id)})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(ref, "itm_") {
			t.Errorf("ref %q", ref)
		}
	}
	if !slices.Contains(opIDs, "1768469400.000100") {
		t.Errorf("op ids %v lack the fixture message", opIDs)
	}
}

// TestItemKeyMatchesManifest: the connector's copy of manifest.ItemKey (it may not import pkg/manifest) agrees on
// any channel and ts a page can carry; a channel the watch refuses is ErrPage, and a ts that is not Slack's one
// spelling gives no event.
func TestItemKeyMatchesManifest(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		ch := rapid.OneOf(rapid.SampledFrom([]string{general, finance, "C0A:B", "D%3A1", "D0KELSODM1", ""}),
			rapid.StringMatching(`[CG][A-Z0-9]{6,23}`)).Draw(rt, "channel")
		ts := rapid.OneOf(rapid.String(), rapid.StringMatching(`[1-9][0-9]{0,11}[.][0-9]{6}`)).Draw(rt, "ts")
		env := []byte(`{"type":"events_api","payload":{"team_id":"T0KELSO01","api_app_id":"A0KELSOAPP",` +
			`"authorizations":[{"team_id":"T0KELSO01","user_id":"U0KELSOBOT"}],` +
			`"event":{"type":"message","channel_type":"channel","channel":` + jsonString(ch) +
			`,"user":"U0KELSOUSR","text":"x","ts":` + jsonString(ts) + `}}}`)
		evs, err := slack.MessageCreated.Normalize(botCtx, kit.RawPage{Streamed: true, Body: env,
			Args: map[string]any{"channel": ch, "team": fakes.SlackTeamID}})
		if !validChannel(ch) {
			if !errors.Is(err, slack.ErrPage) {
				rt.Fatalf("channel %q: %v", ch, err)
			}
			return
		}
		if err != nil {
			rt.Fatal(err)
		}
		evs, lost := conformance.Usable(t, evs)
		if len(evs)+lost != 1 {
			rt.Fatalf("ts %q: %d events and %d unusable messages", ts, len(evs), lost)
		}
		if want := regexp.MustCompile(`^[1-9][0-9]{0,11}[.][0-9]{6}$`).MatchString(ts); want != (len(evs) == 1) {
			rt.Fatalf("ts %q: %d events", ts, len(evs))
		}
		for _, e := range evs {
			if e.Subject.ID != manifest.ItemKey(ch, ts) {
				rt.Fatalf("key %q, manifest %q", e.Subject.ID, manifest.ItemKey(ch, ts))
			}
		}
	})
}

// validChannel is a channel a watch accepts.
func validChannel(ch string) bool {
	return regexp.MustCompile(`^[CG][A-Z0-9]{6,23}$`).MatchString(ch)
}

// jsonString quotes s as a JSON string.
func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// accountCtx is a kit.Ctx that knows only its connection's pinned account; Canonicalize asks for nothing else.
type accountCtx struct {
	kit.Ctx
	account string
}

func (c accountCtx) Connection() kit.Connection {
	return kit.Connection{ID: "con_slack", Connector: slack.ID, Account: c.account}
}

// TestCanonicalize: the arguments are {"channel": channel id}, completed with the connection's workspace as team,
// canonical as given and idempotent; a name, a user id, a direct message, another argument or type, another
// workspace or a connection whose workspace isn't known is invalid_input with a message that quotes nothing it was
// given beyond a clipped argument name.
func TestCanonicalize(t *testing.T) {
	k := slack.MessageCreated
	ctx := accountCtx{account: slackAccount}
	for _, ok := range []string{general, finance, "G0PRIVATE1"} {
		got, err := k.Canonicalize(ctx, map[string]any{"channel": ok})
		if err != nil || got["channel"] != ok || got["team"] != fakes.SlackTeamID || len(got) != 2 {
			t.Errorf("%s: %v %v", ok, got, err)
		}
		again, err := k.Canonicalize(ctx, got)
		if err != nil || !maps.Equal(again, got) {
			t.Errorf("%s: not idempotent: %v %v", ok, again, err)
		}
	}
	for _, bad := range []map[string]any{
		{}, {"channel": "#general"}, {"channel": "general"}, {"channel": fakes.SlackUserID}, {"channel": "c0kelsogen"},
		{"channel": 42}, {"channel": nil}, {"channel": general, "thread_ts": "1.2"}, {strings.Repeat("x", 500): 1},
		{"channel": "C0" + strings.Repeat("A", 40)}, {"channel": "D0KELSODM1"},
		{"channel": general, "team": "T0OTHERWS1"}, {"channel": general, "team": 7},
	} {
		_, err := k.Canonicalize(ctx, bad)
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != problem.InvalidInput || len(ce.Reason) > 200 || strings.Contains(ce.Reason, "xxx") {
			t.Errorf("%v: %v (want invalid_input that never quotes the input)", bad, err)
		}
	}
	for _, c := range []kit.Ctx{nil, accountCtx{}, accountCtx{account: "acme"}, accountCtx{account: "t0lower:U1"}} {
		_, err := k.Canonicalize(c, map[string]any{"channel": general})
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != problem.TargetUnresolved {
			t.Errorf("account %v: %v (want target_unresolved: the workspace is not known yet)", c, err)
		}
	}
}

// envelopeHead starts a streamed message envelope of #general in the fake's workspace, up to the event's fields.
const envelopeHead = `{"type":"events_api","payload":{"team_id":"T0KELSO01","api_app_id":"A0KELSOAPP",` +
	`"authorizations":[{"team_id":"T0KELSO01","user_id":"U0KELSOBOT"}],` +
	`"event":{"type":"message","channel":"C0KELSOGEN","channel_type":"channel",`

// TestNormalizeTitles: a title is the first non-blank line, one line, without control or format characters, with
// spaces collapsed and at most 80 runes.
func TestNormalizeTitles(t *testing.T) {
	for _, tc := range []struct{ text, want string }{
		{"Deploy at 15:00", "Deploy at 15:00"},
		{"\n \n  first\tline  here \nsecond", "first line here"},
		{"a\u202eb\u0007c\u200bd", "abcd"},
		{"line\r\ninjected", "line"},
		{"x\u2028y", "x y"},
		{strings.Repeat("é", 100), strings.Repeat("é", 80) + "…"},
		{strings.Repeat("ab ", 40), strings.TrimSpace(strings.Repeat("ab ", 27)) + "…"},
		{"", ""},
		{" \n\t", ""},
	} {
		env := envelopeHead + `"user":"U1","text":` +
			jsonString(tc.text) + `,"ts":"1768470000.000100"}}}`
		evs, err := slack.MessageCreated.Normalize(botCtx, kit.RawPage{Streamed: true, Body: []byte(env), Args: generalArgs})
		if err != nil || len(evs) != 1 {
			t.Fatalf("%q: %v %v", tc.text, err, evs)
		}
		if evs[0].Subject.Title != tc.want {
			t.Errorf("%q: title %q, want %q", tc.text, evs[0].Subject.Title, tc.want)
		}
	}
}

// TestNormalizeTimestamps: a ts is Slack's one spelling, decimal seconds with a six-digit fraction (the spelling the
// ts targets accept); anything else (another fraction length, no fraction, a sign, an exponent, zero, a leading
// zero, beyond 2^40 seconds) makes the message unusable.
func TestNormalizeTimestamps(t *testing.T) {
	for ts, want := range map[string]string{
		"1768469400.000100":     "2026-01-15T09:30:00.0001Z",
		"1768469400.123456":     "2026-01-15T09:30:00.123456Z",
		"1768469400.1":          "",
		"1768469400.12345":      "",
		"1768469400.1234567":    "",
		"1768469400.123456789":  "",
		"01768469400.000100":    "",
		"1768469400":            "",
		"+1768469400.000100":    "",
		"1768469400.+00100":     "",
		"1e9.000100":            "",
		"0.000100":              "",
		"1768469400.":           "",
		"1768469400.0001000000": "",
		"99999999999999.000001": "",
		"-1.5":                  "",
	} {
		env := envelopeHead + `"user":"U1","text":"x","ts":` +
			jsonString(ts) + `}}}`
		evs, err := slack.MessageCreated.Normalize(botCtx, kit.RawPage{Streamed: true, Body: []byte(env), Args: generalArgs})
		if err != nil {
			t.Fatal(err)
		}
		evs, lost := conformance.Usable(t, evs)
		switch {
		case want == "" && (len(evs) != 0 || lost != 1):
			t.Errorf("%s: %d events and %d unusable messages, want the second alone", ts, len(evs), lost)
		case want != "" && (len(evs) != 1 || evs[0].Time.Format(time.RFC3339Nano) != want):
			t.Errorf("%s: %+v, want %s", ts, evs, want)
		}
	}
}

// FuzzNormalize: any page, polled or streamed, gives events that hold checkEvents, or ErrPage, without a panic;
// the same page gives the same events.
func FuzzNormalize(f *testing.F) {
	f.Add(readPage(f, "history.json"), false)
	var envs []json.RawMessage
	_ = json.Unmarshal(readPage(f, "envelopes.json"), &envs)
	for _, e := range envs {
		f.Add([]byte(e), true)
	}
	f.Add([]byte(`{"ok":true,"messages":[{"ts":"1.1","subtype":"\u0000"}]}`), false)
	_ = json.Unmarshal(readPage(f, "foreign.json"), &envs)
	for _, e := range envs {
		f.Add([]byte(e), true)
	}
	f.Fuzz(func(t *testing.T, body []byte, streamed bool) {
		page := kit.RawPage{Status: 200, Body: body, Streamed: streamed, Args: generalArgs}
		evs, err := slack.MessageCreated.Normalize(botCtx, page)
		if err != nil {
			refused := errors.Is(err, slack.ErrPage) || streamed && errors.Is(err, slack.ErrForeignWorkspace)
			if !refused || len(evs) != 0 {
				t.Fatalf("%v with %d events", err, len(evs))
			}
			return
		}
		again, _ := slack.MessageCreated.Normalize(botCtx, page)
		evs, lost := conformance.Usable(t, evs)
		again, lostAgain := conformance.Usable(t, again)
		a, _ := json.Marshal(goldenEvents(t, evs))
		b, _ := json.Marshal(goldenEvents(t, again))
		if !bytes.Equal(a, b) || lost != lostAgain {
			t.Fatal("not deterministic")
		}
		checkEvents(t, general, evs)
	})
}

// --- the watch against the fake ---

// specPoller stands in for the broker's poll executor on slack.message.created, as 23 Poll specs and the poll
// contract specify it, until the generic watch conformance runs against the fake: the request template
// filled from the canonical arguments and the cursor ({cursor.since} rendered as decimal Unix seconds, the first
// poll start_s before now), cursor pagination, a since cursor at the newest ts minus overlap_s, and a seen-set of
// the item ids and versions it delivered.
type specPoller struct {
	t     *testing.T
	env   *fakes.Env
	spec  manifest.WatchSpec
	args  map[string]any
	since string
	seen  map[string]bool
}

func newPoller(t *testing.T, env *fakes.Env, m manifest.Manifest, args map[string]any) *specPoller {
	return &specPoller{t: t, env: env, spec: m.Watches[slack.KindMessageCreated], args: args, seen: map[string]bool{}}
}

func fill(tpl string, args map[string]any, since string) string {
	out := tpl
	for k, v := range args {
		out = strings.ReplaceAll(out, "{args."+k+"}", fmt.Sprint(v))
	}
	return strings.ReplaceAll(out, "{cursor.since}", since)
}

// poll runs one poll at the script clock's time and returns the streamed-equivalent pages' events, after the
// seen-set.
func (p *specPoller) poll() []kit.Event {
	p.t.Helper()
	now := p.env.Clock.Now()
	if p.since == "" {
		p.since = fakes.SlackTS(now.Add(-300 * time.Second)) // start_s
	}
	var events []kit.Event
	newest := p.since
	page := ""
	for range p.spec.Pages.Max {
		q := url.Values{}
		for k, v := range p.spec.Request.Query {
			q.Set(k, fill(v, p.args, p.since))
		}
		if page != "" {
			q.Set(p.spec.Pages.Param, page)
		}
		req, _ := http.NewRequestWithContext(context.Background(), p.spec.Request.Method,
			"https://"+fakes.HostSlack+"/api"+p.spec.Request.Path+"?"+q.Encode(), nil)
		req.Header.Set("Authorization", "Bearer "+fakes.SlackBotToken)
		resp, err := p.env.Client().Do(req)
		if err != nil {
			p.t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var raw struct {
			Messages []map[string]any `json:"messages"`
			Meta     struct {
				Next string `json:"next_cursor"`
			} `json:"response_metadata"`
		}
		if err := json.Unmarshal(body, &raw); err != nil {
			p.t.Fatal(err)
		}
		// The seen-set: drop items (id, version) delivered before, as the broker does within the overlap.
		var keep []map[string]any
		for _, m := range raw.Messages {
			ts, _ := m["ts"].(string)
			newest = maxTS(newest, ts)
			if !p.seen[ts] {
				p.seen[ts] = true
				keep = append(keep, m)
			}
		}
		filtered, _ := json.Marshal(map[string]any{"ok": true, "messages": keep})
		evs, err := slack.MessageCreated.Normalize(botCtx, kit.RawPage{Status: resp.StatusCode, Body: filtered, Args: p.args})
		if err != nil {
			p.t.Fatal(err)
		}
		events = append(events, evs...)
		if page = raw.Meta.Next; page == "" {
			break
		}
	}
	// since = newest - overlap_s, as a decimal with the same fraction digits.
	if newest != p.since {
		sec, frac, _ := strings.Cut(newest, ".")
		n, _ := strconv.ParseInt(sec, 10, 64)
		p.since = strconv.FormatInt(n-int64(p.spec.Cursor.OverlapS), 10) + "." + frac
	}
	return events
}

// maxTS is the later of two Slack timestamps, compared as decimals (seconds, then the fraction padded to 9 digits).
func maxTS(a, b string) string {
	split := func(ts string) (int64, string) {
		sec, frac, _ := strings.Cut(ts, ".")
		n, _ := strconv.ParseInt(sec, 10, 64)
		return n, (frac + "000000000")[:9]
	}
	as, af := split(a)
	bs, bf := split(b)
	if bs > as || (bs == as && bf > af) {
		return b
	}
	return a
}

// socketClient is a minimal socket-mode client: it opens the stream with the stream slot's app-level token as the
// manifest's stream spec says, filters envelopes by the spec's target pointer against the watched channels (the
// broker's target filter) and acknowledges every envelope by its ack pointer.
type socketClient struct {
	t      *testing.T
	conn   *tls.Conn
	r      *bufio.Reader
	stream manifest.Stream
}

// socketURLInFence is the broker's check before it dials a socket URL a connect call returned:
// wss only, and the https form of its host, port and path inside the
// stream slot's fence by the fence's prefix rule (the query, the ticket, is dropped), and not the connect call's
// own URL.
func socketURLInFence(m manifest.Manifest, raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "wss" || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return false
	}
	https := (&url.URL{Scheme: "https", Host: u.Host, Path: u.Path}).String()
	s := m.Streams[0]
	connect := "https://slack.com/api" + s.Connect.Path // the default fence's base and the connect path
	return https != connect && manifest.FenceHolds(m.Fence[s.Slot], https)
}

// TestStreamFence: the stream's connect call and the socket hosts Slack serves are the stream slot's fence and
// nothing else of Slack's; the URL the fake returns is inside it, and hostile answers to apps.connections.open
// (another host, a host that only ends like Slack's, a ws:// downgrade, another path, userinfo, another scheme)
// are outside, also when the fake returns them (fakes.Slack.SetSocketURL). The broker implements the check; this pins
// what it checks against.
func TestStreamFence(t *testing.T) {
	m := withWatches(t)
	if len(m.Streams) != 1 {
		t.Fatalf("streams %+v", m.Streams)
	}
	s := m.Streams[0]
	if s.Slot != "stream" || s.Connect == nil || s.Connect.URLPointer != "/url" {
		t.Fatalf("stream %+v", s)
	}
	want := []string{"https://slack.com/api/apps.connections.open", "https://wss-primary.slack.com/link/", "https://wss-backup.slack.com/link/"}
	if !slices.Equal(m.Fence["stream"], want) {
		t.Errorf("stream fence %v, want %v", m.Fence["stream"], want)
	}
	if !manifest.FenceHolds(m.Fence["stream"], "https://slack.com/api"+s.Connect.Path) {
		t.Errorf("the connect call %s is outside the stream fence", s.Connect.Path)
	}
	for _, ok := range []string{
		"wss://wss-primary.slack.com/link/?ticket=abc&app_id=A0KELSOAPP",
		"wss://wss-backup.slack.com/link/?ticket=abc",
	} {
		if !socketURLInFence(m, ok) {
			t.Errorf("%s: outside the fence", ok)
		}
	}
	for _, bad := range []string{
		"wss://evil.example/link/?ticket=abc",
		"wss://wss-primary.slack.com.evil.example/link/?ticket=abc",
		"wss://evilwss-primary.slack.com/link/?ticket=abc",
		"ws://wss-primary.slack.com/link/?ticket=abc",
		"https://wss-primary.slack.com/link/?ticket=abc",
		"wss://wss-primary.slack.com/other/?ticket=abc",
		"wss://wss-primary.slack.com/link",
		"wss://wss-primary.slack.com@evil.example/link/?ticket=abc",
		"wss://wss-primary.slack.com:8443/link/?ticket=abc",
		"wss://slack.com/api/apps.connections.open",
		"wss://wss-primary.slack.com/link/../api/?ticket=abc",
		"",
	} {
		if socketURLInFence(m, bad) {
			t.Errorf("%s: inside the fence", bad)
		}
	}

	env := fakes.Start(t)
	for _, hostile := range []string{"wss://evil.example/link/?ticket={ticket}", "ws://" + fakes.HostSlackSocket + "/link/?ticket={ticket}"} {
		env.Slack.SetSocketURL(hostile)
		req, _ := http.NewRequestWithContext(t.Context(), s.Connect.Method, "https://"+fakes.HostSlack+"/api"+s.Connect.Path, nil)
		req.Header.Set("Authorization", "Bearer "+fakes.SlackAppToken)
		resp, err := env.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var open struct {
			URL string `json:"url"`
		}
		err = json.NewDecoder(resp.Body).Decode(&open)
		_ = resp.Body.Close()
		if err != nil || open.URL == "" || socketURLInFence(m, open.URL) {
			t.Errorf("%s: answered %v, %v", hostile, err, socketURLInFence(m, open.URL))
		}
	}
}

func openSocket(t *testing.T, env *fakes.Env, m manifest.Manifest) *socketClient {
	t.Helper()
	s := m.Streams[0]
	req, _ := http.NewRequestWithContext(context.Background(), s.Connect.Method, "https://"+fakes.HostSlack+"/api"+s.Connect.Path, nil)
	req.Header.Set("Authorization", "Bearer "+fakes.SlackAppToken)
	resp, err := env.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var open map[string]any
	if err := json.Unmarshal(body, &open); err != nil {
		t.Fatal(err)
	}
	wss, _ := open[strings.TrimPrefix(s.Connect.URLPointer, "/")].(string)
	u, err := url.Parse(wss)
	if err != nil || u.Scheme != "wss" {
		t.Fatalf("socket url %q: %v", wss, err)
	}
	// The stream fence: the socket's host and path lie inside the stream slot's fence (as https).
	if !socketURLInFence(m, wss) {
		t.Fatalf("socket url %s outside the stream fence %v", u.Redacted(), m.Fence["stream"])
	}
	raw, err := env.DialContext(context.Background(), "tcp", u.Host+":443")
	if err != nil {
		t.Fatal(err)
	}
	conn := tls.Client(raw, &tls.Config{ServerName: u.Host, RootCAs: env.CA.Pool, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		u.RequestURI(), u.Host, base64.StdEncoding.EncodeToString(key))
	r := bufio.NewReader(conn)
	hs, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = hs.Body.Close() // a 101 has no body; the connection stays open
	if hs.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %d", hs.StatusCode)
	}
	c := &socketClient{t: t, conn: conn, r: r, stream: s}
	t.Cleanup(func() { _ = conn.Close() })
	if hello := c.next(); hello == nil || !bytes.Contains(hello, []byte(`"hello"`)) {
		t.Fatalf("no hello: %s", hello)
	}
	return c
}

// next reads one server frame; nil when the socket closed.
func (c *socketClient) next() []byte {
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var h [2]byte
	if _, err := io.ReadFull(c.r, h[:]); err != nil {
		return nil
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		_, _ = io.ReadFull(c.r, b[:])
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		_, _ = io.ReadFull(c.r, b[:])
		n = binary.BigEndian.Uint64(b[:])
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(c.r, p); err != nil {
		return nil
	}
	return p
}

// ack sends {"envelope_id": id} as a masked client frame.
func (c *socketClient) ack(id string) {
	payload, _ := json.Marshal(map[string]string{"envelope_id": id})
	frame := []byte{0x81, 0x80 | byte(len(payload))}
	mask := []byte{1, 2, 3, 4}
	frame = append(frame, mask...)
	for i, b := range payload {
		frame = append(frame, b^mask[i%4])
	}
	if _, err := c.conn.Write(frame); err != nil {
		c.t.Fatal(err)
	}
}

// pointer resolves a JSON pointer of the stream spec in a message.
func pointer(msg []byte, ptr string) string {
	var v any
	if json.Unmarshal(msg, &v) != nil {
		return ""
	}
	for _, tok := range strings.Split(strings.TrimPrefix(ptr, "/"), "/") {
		switch t := v.(type) {
		case map[string]any:
			v = t[tok]
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(t) {
				return ""
			}
			v = t[i]
		default:
			return ""
		}
	}
	s, _ := v.(string)
	return s
}

// receive reads n envelopes, acknowledges each, and returns the events of those whose target is watched (the
// broker's filter) and the number dropped.
func (c *socketClient) receive(n int, watched map[string]map[string]any) ([]kit.Event, int) {
	c.t.Helper()
	var events []kit.Event
	dropped := 0
	for range n {
		msg := c.next()
		if msg == nil {
			c.t.Fatal("socket closed")
		}
		if id := pointer(msg, c.stream.Ack); id != "" {
			c.ack(id)
		}
		// The broker's target filter: every named target matches the source's canonical argument.
		args, ok := watched[pointer(msg, c.stream.Targets["channel"])]
		if ok {
			for name, ptr := range c.stream.Targets {
				if pointer(msg, ptr) != args[name] {
					ok = false
				}
			}
		}
		if !ok {
			dropped++
			continue
		}
		evs, err := slack.MessageCreated.Normalize(botCtx, kit.RawPage{Streamed: true, Body: msg, Args: args})
		if err != nil {
			c.t.Fatal(err)
		}
		events = append(events, evs...)
	}
	return events, dropped
}

// TestWatchAgainstFake drives the fake's change script through the poll spec and the normaliser, with the latency
// probe (conformance/testkit/latency) on the fake clock: after an idle hour a message reaches the queue within the
// chat cap (30 s) by polls alone (the stream slot empty), each message once although the overlap re-reads it; a
// message in a channel nobody watches never shows; a reply in a thread stays out of the history poll.
func TestWatchAgainstFake(t *testing.T) {
	m := withWatches(t)
	env := fakes.Start(t)
	probe, err := latency.New()
	if err != nil {
		t.Fatal(err)
	}
	p := newPoller(t, env, m, generalArgs)
	// The first poll reads start_s (300 s) back: the fixtures' three top-level messages, posted at the clock's start.
	if evs := p.poll(); len(evs) != 3 {
		t.Fatalf("first poll: %d events, want the 3 fixture messages within start_s", len(evs))
	}
	env.Slack.Script.Advance(10 * time.Minute)
	if evs := p.poll(); len(evs) != 0 {
		t.Fatalf("a re-poll reports %d events again", len(evs))
	}
	// An idle hour, then messages at odd offsets between polls every max_s (the slowest a source polls at idle).
	env.Slack.Script.Advance(time.Hour)
	start := env.Clock.Now()
	changes := []fakes.Change{
		{At: start.Add(7 * time.Second), Kind: fakes.ChangeMessage, Target: general, Data: map[string]any{"text": "first after the idle hour"}},
		{At: start.Add(29 * time.Second), Kind: fakes.ChangeMessage, Target: general, Data: map[string]any{"text": "bot says hi", "bot_id": "B0CIBOT001"}},
		{At: start.Add(31 * time.Second), Kind: fakes.ChangeMessage, Target: finance, Data: map[string]any{"text": "not watched"}},
		{At: start.Add(44 * time.Second), Kind: fakes.ChangeComment, Target: general, ID: parent, Data: map[string]any{"text": "a reply in the thread"}},
		{At: start.Add(61 * time.Second), Kind: fakes.ChangeMessage, Target: general, Data: map[string]any{"text": "last"}},
	}
	env.Slack.Script.At(changes...)
	for _, c := range changes {
		if c.Target == general && c.Kind == fakes.ChangeMessage {
			probe.Changed(manifest.ItemKey(general, fakes.SlackTS(c.At)), c.At)
		}
	}
	got := map[string]int{}
	for range 4 { // polls at +30 s … +120 s
		env.Slack.Script.Advance(time.Duration(m.Watches[slack.KindMessageCreated].Cadence.MaxS) * time.Second)
		for _, e := range p.poll() {
			got[e.Subject.ID]++
			probe.Committed(e.Subject.ID, e.Type, env.Clock.Now())
		}
	}
	checkProbe(t, probe)
	if len(got) != 3 {
		t.Errorf("events %v, want the three top-level messages in #general", got)
	}
	for k, n := range got {
		if n != 1 {
			t.Errorf("%s reported %d times", k, n)
		}
	}
}

func checkProbe(t *testing.T, probe *latency.Probe) {
	t.Helper()
	ms, errs := probe.Results()
	for _, e := range errs {
		t.Error(e)
	}
	for _, x := range ms {
		if x.Over() {
			t.Errorf("%s: latency %v over its cap %v (committed %v)", x.Key, x.Latency, x.Cap, x.Committed)
		}
	}
}

// TestStreamAgainstFake: with the stream slot set, the socket-mode stream delivers each new message and thread
// reply in the watched channel at once (0 s on the fake clock), acknowledged by envelope id; messages for a channel
// the bot is in but nobody watches are dropped by the target filter; edits and deletions push no event. After a
// dropped socket the reconcile poll at the cap catches the message the stream missed, and a reconnect resumes the
// stream; the poll and the stream give one event id for the same message.
func TestStreamAgainstFake(t *testing.T) {
	m := withWatches(t)
	env := fakes.Start(t)
	env.Slack.AddChannel("C0KELSORND", "random", false, fakes.SlackUserID, fakes.SlackBotUserID)
	probe, err := latency.New()
	if err != nil {
		t.Fatal(err)
	}
	watched := map[string]map[string]any{general: generalArgs}
	p := newPoller(t, env, m, generalArgs)
	p.poll()
	c := openSocket(t, env, m)

	env.Slack.Script.Advance(time.Hour)
	at := env.Clock.Now()
	env.Slack.Script.At(
		fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: general, Data: map[string]any{"text": "streamed"}},
		fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: "C0KELSORND", Data: map[string]any{"text": "lunch?"}},
		fakes.Change{At: at, Kind: fakes.ChangeComment, Target: general, ID: parent, Data: map[string]any{"text": "reply"}},
		fakes.Change{At: at, Kind: fakes.ChangeUpdate, Target: general, ID: parent, Data: map[string]any{"text": "edited"}},
		fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: finance, Data: map[string]any{"text": "bot is not in #finance"}},
	)
	probe.Changed(manifest.ItemKey(general, fakes.SlackTS(at)), at)
	probe.Changed(manifest.ItemKey(general, fakes.SlackTS(at.Add(time.Microsecond))), at) // the reply: the next free ts
	evs, dropped := c.receive(4, watched)                                                 // #finance pushes nothing: the bot isn't a member
	for _, e := range evs {
		probe.Committed(e.Subject.ID, e.Type, env.Clock.Now())
	}
	if len(evs) != 2 || dropped != 1 {
		t.Fatalf("stream gave %d events, dropped %d; want the message and the reply, one dropped", len(evs), dropped)
	}
	streamed := map[string]bool{evs[0].Subject.ID: true, evs[1].Subject.ID: true}
	deadline := time.Now().Add(5 * time.Second)
	for len(env.Slack.SocketAcks()) < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := len(env.Slack.SocketAcks()); n != 4 {
		t.Errorf("%d acks, want 4", n)
	}

	// The reconcile poll sees the streamed top-level message again: the same item key and version, so the same
	// event id; the queue keeps one copy.
	env.Slack.Script.Advance(30 * time.Second)
	for _, e := range p.poll() {
		if !streamed[e.Subject.ID] {
			t.Errorf("poll found %s, which the stream didn't deliver", e.Subject.ID)
		}
	}

	// The socket drops; a message while it is down arrives by the poll at the cap.
	env.Slack.DropSlackSockets()
	if c.next() != nil {
		t.Fatal("socket still open")
	}
	down := env.Clock.Now().Add(3 * time.Second)
	env.Slack.Script.At(fakes.Change{At: down, Kind: fakes.ChangeMessage, Target: general, Data: map[string]any{"text": "while down"}})
	probe.Changed(manifest.ItemKey(general, fakes.SlackTS(down)), down)
	env.Slack.Script.Advance(30 * time.Second)
	for _, e := range p.poll() {
		probe.Committed(e.Subject.ID, e.Type, env.Clock.Now())
	}

	// Reconnect: the stream resumes.
	c = openSocket(t, env, m)
	again := env.Clock.Now()
	env.Slack.Script.At(fakes.Change{At: again, Kind: fakes.ChangeMessage, Target: general, Data: map[string]any{"text": "back"}})
	probe.Changed(manifest.ItemKey(general, fakes.SlackTS(again)), again)
	evs, _ = c.receive(1, watched)
	for _, e := range evs {
		probe.Committed(e.Subject.ID, e.Type, env.Clock.Now())
	}
	checkProbe(t, probe)
	for _, x := range func() []latency.Measure { ms, _ := probe.Results(); return ms }() {
		if x.Key == manifest.ItemKey(general, fakes.SlackTS(at)) && x.Latency != 0 {
			t.Errorf("streamed message latency %v on the fake clock, want 0", x.Latency)
		}
	}

	// Slack's disconnect message closes the socket.
	env.Slack.Disconnect("refresh_requested")
	if msg := c.next(); msg == nil || !bytes.Contains(msg, []byte(`"disconnect"`)) {
		t.Errorf("no disconnect message: %s", msg)
	}
}

// TestStreamNeedsAppToken: apps.connections.open refuses the bot token (the default slot's credential): the
// stream needs the stream slot's app-level token.
func TestStreamNeedsAppToken(t *testing.T) {
	env := fakes.Start(t)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://"+fakes.HostSlack+"/api/apps.connections.open", nil)
	req.Header.Set("Authorization", "Bearer "+fakes.SlackBotToken)
	resp, err := env.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if !bytes.Contains(body, []byte(`"not_allowed_token_type"`)) {
		t.Errorf("bot token opened a socket: %s", body)
	}
}

// TestGenericWatchConformance runs slack.message.created's poll spec (exclusive unix since, start_s, cursor pages)
// through the broker's poll executor (pkg/pollspec) against the fake by polls alone (no stream), at the slowest
// pace the chat cap allows: each top-level message in the watched channel arrives once within the cap; a message in
// another channel and a thread reply (stream only) are not reported; no request leaves the fence or the read routes.
func TestGenericWatchConformance(t *testing.T) {
	env := fakes.Start(t)
	s := env.Slack.Script
	s.Advance(10 * time.Minute) // past the fixtures' messages, which are up to 3 minutes after the clock's start
	t0 := s.Clock().Now()
	changes := []fakes.Change{
		{At: t0.Add(7 * time.Second), Kind: fakes.ChangeMessage, Target: general, Data: map[string]any{"text": "first"}},
		{At: t0.Add(29 * time.Second), Kind: fakes.ChangeMessage, Target: general, Data: map[string]any{"text": "bot says hi", "bot_id": "B0CIBOT001"}},
		{At: t0.Add(31 * time.Second), Kind: fakes.ChangeMessage, Target: finance, Data: map[string]any{"text": "not watched"}},
		{At: t0.Add(44 * time.Second), Kind: fakes.ChangeComment, Target: general, ID: parent, Data: map[string]any{"text": "a reply in the thread"}},
		{At: t0.Add(61 * time.Second), Kind: fakes.ChangeMessage, Target: general, Data: map[string]any{"text": "last"}},
		{At: t0.Add(61*time.Second + time.Millisecond), Kind: fakes.ChangeMessage, Target: general, Data: map[string]any{"text": "right after"}},
	}
	rep := watch.Run(t, watch.Case{Manifest: loadManifest(t), Kind: slack.KindMessageCreated, Args: generalArgs,
		Client: env.Client(), Header: map[string]http.Header{"": {"Authorization": {"Bearer " + fakes.SlackBotToken}}},
		Script: s, Changes: changes, Prime: true,
		Expect: func(c fakes.Change) (watch.Event, bool) {
			return watch.Event{Type: "message.created", ID: manifest.ItemKey(general, fakes.SlackTS(c.At))},
				c.Kind == fakes.ChangeMessage && c.Target == general
		},
		Normalize: func(_ string, p watch.RawPage) ([]watch.Event, error) {
			evs, err := slack.MessageCreated.Normalize(botCtx, kit.RawPage{Status: p.Status, Header: p.Header, Body: p.Body, Args: generalArgs})
			if err != nil {
				return nil, err
			}
			out := make([]watch.Event, 0, len(evs))
			for _, e := range evs {
				out = append(out, watch.Event{Type: e.Type, ID: e.Subject.ID})
			}
			return out, nil
		}})
	if rep.Gaps != 0 || rep.Failures != 0 || rep.Events != 4 {
		t.Fatalf("report %+v", rep)
	}
}
