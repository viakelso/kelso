package slack_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/watch"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/slack"
	pkglatency "viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/manifest"
)

// The user view's watch kinds: slack.dm.message.created and slack.thread.changed.

var (
	dmArgs     = map[string]any{"team": fakes.SlackTeamID}
	threadArgs = map[string]any{"channel": general, "ts": parent, "team": fakes.SlackTeamID}
)

// TestUserWatchSection: both kinds are in the manifest and registered, their specs agree with it, they lint clean,
// their caps are the chat class's 30 s, their rate groups fit at the caps and one more source would not; the DM
// kind is a fan-out over the IM and group DM listing with the broker's channel member, fed by the socket-mode
// stream too (slack 1.10.0: matched by the authorization's account and team and channel_type im or mpim, its poll
// at its cadence beside it); the thread kind has no stream, floors its since cursor and keys items by the thread.
func TestUserWatchSection(t *testing.T) {
	m := loadManifest(t)
	for _, f := range manifest.Lint(m) {
		t.Errorf("lint: %v", f)
	}
	for _, k := range []kit.WatchKind{slack.DMMessageCreated, slack.ThreadChanged} {
		s := k.Spec()
		w, ok := m.Watches[s.Kind]
		if !ok || !slices.Contains(slack.Watches(), k) {
			t.Fatalf("%s: not in the manifest or not registered", s.Kind)
		}
		if s.Op != w.Op || s.Item != manifest.ItemType(s.Kind) || !slices.Equal(s.Events, []string{"message.created"}) {
			t.Errorf("spec %+v against manifest %+v", s, w)
		}
		for _, o := range m.Ops {
			if manifest.OpRef(o) == w.Op && (o.Identity == nil || o.Identity.Type != s.Item || o.Identity.ID != w.Item.ID ||
				o.Identity.Scope != "channel") {
				t.Errorf("%s identity %+v", w.Op, o.Identity)
			}
		}
		capS, ok := manifest.KindCap(w)
		if !ok || capS != 30*time.Second || time.Duration(w.Cadence.MaxS)*time.Second > capS {
			t.Errorf("%s: cap %v, cadence %+v", s.Kind, capS, w.Cadence)
		}
		if !manifest.SourcesAtCapFits(m, w.RateGroup) {
			t.Errorf("%s: sources_at_cap does not fit %s", s.Kind, w.RateGroup)
		}
		m2 := loadManifest(t)
		g := m2.RateGroups[w.RateGroup]
		g.SourcesAtCap++
		m2.RateGroups[w.RateGroup] = g
		if manifest.SourcesAtCapFits(m2, w.RateGroup) {
			t.Errorf("%s: sources_at_cap of %s is not the most that fits", s.Kind, w.RateGroup)
		}
		if c := w.Cursor; c.Render != manifest.RenderUnix || c.StartS != 300 || !c.Exclusive {
			t.Errorf("%s: cursor %+v", s.Kind, c)
		}
	}
	if th := m.Watches[slack.KindThreadChanged]; th.Stream != "" || th.StreamMatch != nil {
		t.Errorf("thread kind stream %q %+v", th.Stream, th.StreamMatch)
	}
	dmw := m.Watches[slack.KindDMMessageCreated]
	if sm := dmw.StreamMatch; dmw.Stream != "slack.socket_mode" || sm == nil || sm.Account != "/payload/authorizations/0" ||
		!maps.Equal(sm.Targets, map[string]string{"team": "/payload/authorizations/0/team_id"}) || sm.Where == nil ||
		sm.Where.Pointer != "/payload/event/channel_type" || !slices.Equal(sm.Where.Types, []string{"im", "mpim"}) ||
		!sm.KeepCadence {
		t.Errorf("dm stream %q %+v", dmw.Stream, sm)
	}
	dm := m.Watches[slack.KindDMMessageCreated]
	if e := dm.Each; e == nil || e.Request.Path != "/conversations.list" || e.Request.Query["types"] != "im,mpim" ||
		e.Arg != "channel" || e.Into != "/channel" || e.Max != 4 || dm.RequestsPerPoll != 2+e.Max || dm.RateGroup != "history" {
		t.Errorf("dm fan-out %+v", dm.Each)
	}
	if f := dm.Each.First; f == nil || f.Op != "slack.search.messages@1" || f.Request.Path != "/search.messages" ||
		f.Request.Query["query"] != "to:me" || f.Request.Query["sort"] != "timestamp" || f.ID != "/channel/id" ||
		f.Item != "/ts" || f.At != "/ts" {
		t.Errorf("dm recency %+v", dm.Each.First)
	}
	th := m.Watches[slack.KindThreadChanged]
	if !th.Cursor.Floor || th.Item.ID != "/thread_ts" || th.Item.Version != "/ts" || th.RateGroup != "replies" {
		t.Errorf("thread spec %+v", th)
	}
}

// TestUserWatchCanonicalize: the DM kind takes no argument but the connection's own team; the thread kind takes a
// conversation id and Slack's one ts spelling. Anything else is invalid_input, and both are idempotent.
func TestUserWatchCanonicalize(t *testing.T) {
	ctx := accountCtx{account: slackAccount}
	got, err := slack.DMMessageCreated.Canonicalize(ctx, map[string]any{})
	if err != nil || !maps.Equal(got, dmArgs) {
		t.Fatalf("dm: %v %v", got, err)
	}
	if again, err := slack.DMMessageCreated.Canonicalize(ctx, got); err != nil || !maps.Equal(again, got) {
		t.Fatalf("dm not idempotent: %v %v", again, err)
	}
	got, err = slack.ThreadChanged.Canonicalize(ctx, map[string]any{"channel": general, "ts": parent})
	if err != nil || !maps.Equal(got, threadArgs) {
		t.Fatalf("thread: %v %v", got, err)
	}
	if again, err := slack.ThreadChanged.Canonicalize(ctx, got); err != nil || !maps.Equal(again, got) {
		t.Fatalf("thread not idempotent: %v %v", again, err)
	}
	for _, tc := range []struct {
		k    kit.WatchKind
		args map[string]any
	}{
		{slack.DMMessageCreated, map[string]any{"channel": fakes.SlackDM}},
		{slack.DMMessageCreated, map[string]any{"team": "T0OTHERWS"}},
		{slack.ThreadChanged, map[string]any{"channel": general}},
		{slack.ThreadChanged, map[string]any{"channel": "#general", "ts": parent}},
		{slack.ThreadChanged, map[string]any{"channel": general, "ts": "1768469400.0001"}},
		{slack.ThreadChanged, map[string]any{"channel": general, "ts": 1768469400.0001}},
		{slack.ThreadChanged, map[string]any{"channel": general, "ts": parent, "oldest": "1.000000"}},
	} {
		_, err := tc.k.Canonicalize(ctx, tc.args)
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != problem.InvalidInput {
			t.Errorf("%s %v: %v", tc.k.Spec().Kind, tc.args, err)
		}
	}
	_, err = slack.DMMessageCreated.Canonicalize(accountCtx{}, map[string]any{})
	if ce := (*kit.CallError)(nil); !errors.As(err, &ce) || ce.Code != problem.TargetUnresolved {
		t.Errorf("a connection without a known workspace: %v, want target_unresolved", err)
	}
}

// checkUserEvents holds for every event of a user view kind: message.created, the kind's item type, a subject id
// that is subject(e)'s item key, a time equal to the version.
func checkUserEvents(t testing.TB, item string, subject func(kit.Event) string, evs []kit.Event) {
	t.Helper()
	for _, e := range evs {
		if e.Type != "message.created" || e.Subject.Type != item || e.Deleted {
			t.Errorf("event %+v", e)
		}
		if _, err := pkglatency.ClassOf(e.Type); err != nil {
			t.Error(err)
		}
		if e.Subject.ID != subject(e) {
			t.Errorf("subject id %q", e.Subject.ID)
		}
		if fakes.SlackTS(e.Time) != e.Version {
			t.Errorf("time %v for version %s", e.Time, e.Version)
		}
	}
}

// TestNormalizeDM: a fan-out page names its conversation in "channel" (the broker's); its messages become
// message.created events about slack.dm.message keyed by that conversation and the ts, oldest first; edits are
// skipped, messages without a ts unusable. A page without a usable channel, without the team, streamed without a
// connection to check it against (TestNormalizeDMStreamed), or failed is ErrPage.
func TestNormalizeDM(t *testing.T) {
	body := readPage(t, "dm.json")
	evs, err := slack.DMMessageCreated.Normalize(nil, kit.RawPage{Status: 200, Body: body, Args: dmArgs})
	if err != nil {
		t.Fatal(err)
	}
	evs, lost := conformance.Usable(t, evs)
	if lost != 1 {
		t.Errorf("%d unusable messages, want 1", lost)
	}
	checkUserEvents(t, slack.ItemDMMessage, func(e kit.Event) string { return manifest.ItemKey(fakes.SlackDM, e.Version) }, evs)
	if len(evs) != 3 || !slices.IsSortedFunc(evs, func(a, b kit.Event) int { return a.Time.Compare(b.Time) }) {
		t.Fatalf("%d events, want 3 oldest first", len(evs))
	}
	testkit.GoldenJSON(t, "events/dm", goldenEvents(t, evs))
	for name, page := range map[string]kit.RawPage{
		"no channel":    {Status: 200, Body: bytes.Replace(body, []byte(`"channel": "D0KELSODM1",`), nil, 1), Args: dmArgs},
		"bad channel":   {Status: 200, Body: bytes.Replace(body, []byte(`"D0KELSODM1"`), []byte(`"#dm"`), 1), Args: dmArgs},
		"channel list":  {Status: 200, Body: bytes.Replace(body, []byte(`"D0KELSODM1"`), []byte(`["D0KELSODM1"]`), 1), Args: dmArgs},
		"no team":       {Status: 200, Body: body},
		"streamed":      {Status: 200, Body: body, Args: dmArgs, Streamed: true},
		"failed":        {Status: 500, Body: body, Args: dmArgs},
		"ok false":      {Status: 200, Body: []byte(`{"ok":false,"error":"missing_scope","channel":"D0KELSODM1"}`), Args: dmArgs},
		"not json":      {Status: 200, Body: []byte(`<html>`), Args: dmArgs},
		"messages type": {Status: 200, Body: []byte(`{"ok":true,"channel":"D0KELSODM1","messages":{}}`), Args: dmArgs},
	} {
		if evs, err := slack.DMMessageCreated.Normalize(nil, page); !errors.Is(err, slack.ErrPage) || len(evs) != 0 {
			t.Errorf("%s: %v, %d events", name, err, len(evs))
		}
	}
}

// dmEnvelope is a socket-mode envelope of a message event for the installation of user in team.
func dmEnvelope(team, user, app, event string) []byte {
	return []byte(`{"envelope_id":"env-1","type":"events_api","accepts_response_payload":false,"payload":{` +
		`"type":"event_callback","team_id":"` + team + `","api_app_id":"` + app + `","authorizations":[{"team_id":"` +
		team + `","user_id":"` + user + `","is_bot":false,"is_enterprise_install":false}],"event_context":"EC1",` +
		`"event":` + event + `}}`)
}

// TestNormalizeDMStreamed (slack 1.10.0): a streamed envelope of a message in a direct conversation (an IM or a
// group DM, whatever its id's prefix; a thread reply too) for the connection's own installation is one message.created about
// slack.dm.message with the subject id and version the poll gives the same message, so streamed and polled copies
// are one event; also unmarked. Another user's or workspace's installation, none, or no app id is
// ErrForeignWorkspace; a channel message, an edit, a disconnect and a malformed conversation are no change; a page
// whose connection has no account, or another workspace than the source, is ErrPage.
func TestNormalizeDMStreamed(t *testing.T) {
	ctx := accountCtx{account: slackAccount}
	msg := func(channel, typ, extra string) string {
		return `{"type":"message","channel":"` + channel + `","channel_type":"` + typ + `","user":"` + fakes.SlackOutsiderID +
			`","text":"streamed hello","ts":"1768469900.000900","event_ts":"1768469900.000900"` + extra + `}`
	}
	own := func(event string) []byte {
		return dmEnvelope(fakes.SlackTeamID, fakes.SlackUserID, fakes.SlackAppID, event)
	}
	for name, page := range map[string]kit.RawPage{
		"im":           {Body: own(msg(fakes.SlackDM, "im", "")), Streamed: true},
		"group dm":     {Body: own(msg(fakes.SlackGroupDM, "mpim", "")), Streamed: true},
		"group dm, C":  {Body: own(msg("C0KELSOMP2", "mpim", "")), Streamed: true}, // channel_type decides, not the prefix
		"thread reply": {Body: own(msg(fakes.SlackDM, "im", `,"thread_ts":"1768469700.000600"`)), Streamed: true},
		"unmarked":     {Body: own(msg(fakes.SlackDM, "im", ""))},
	} {
		page.Status, page.Args = 200, dmArgs
		evs, err := slack.DMMessageCreated.Normalize(ctx, page)
		if err != nil || len(evs) != 1 {
			t.Fatalf("%s: %v, %d events", name, err, len(evs))
		}
		var item struct {
			Channel string `json:"channel"`
		}
		_ = json.Unmarshal(evs[0].Item, &item)
		checkUserEvents(t, slack.ItemDMMessage, func(e kit.Event) string { return manifest.ItemKey(item.Channel, e.Version) }, evs)
		if evs[0].Version != "1768469900.000900" || evs[0].Actor == nil || evs[0].Actor.ID != fakes.SlackOutsiderID {
			t.Errorf("%s: event %+v", name, evs[0])
		}
	}

	// The same message polled: one subject id and version.
	polled := []byte(`{"ok":true,"channel":"` + fakes.SlackDM + `","messages":[{"type":"message","user":"` +
		fakes.SlackOutsiderID + `","text":"streamed hello","ts":"1768469900.000900"}]}`)
	pe, err := slack.DMMessageCreated.Normalize(ctx, kit.RawPage{Status: 200, Body: polled, Args: dmArgs})
	se, err2 := slack.DMMessageCreated.Normalize(ctx, kit.RawPage{Status: 200, Body: own(msg(fakes.SlackDM, "im", "")), Args: dmArgs, Streamed: true})
	if err != nil || err2 != nil || len(pe) != 1 || len(se) != 1 || pe[0].Subject != se[0].Subject || pe[0].Version != se[0].Version {
		t.Errorf("polled %+v %v, streamed %+v %v", pe, err, se, err2)
	}

	for name, body := range map[string][]byte{
		"another user":      dmEnvelope(fakes.SlackTeamID, fakes.SlackPeerID, fakes.SlackAppID, msg(fakes.SlackDM, "im", "")),
		"another workspace": dmEnvelope("T0OTHERWS1", fakes.SlackUserID, fakes.SlackAppID, msg(fakes.SlackDM, "im", "")),
		"no app":            dmEnvelope(fakes.SlackTeamID, fakes.SlackUserID, "", msg(fakes.SlackDM, "im", "")),
		"no authorizations": bytes.Replace(own(msg(fakes.SlackDM, "im", "")), []byte(`"authorizations":[`), []byte(`"authorizations_":[`), 1),
	} {
		evs, err := slack.DMMessageCreated.Normalize(ctx, kit.RawPage{Status: 200, Body: body, Args: dmArgs, Streamed: true})
		if !errors.Is(err, slack.ErrForeignWorkspace) || len(evs) != 0 {
			t.Errorf("%s: %v, %d events", name, err, len(evs))
		}
	}
	for name, body := range map[string][]byte{
		"channel message": own(msg(general, "channel", "")),
		"bad channel":     own(msg("#dm", "im", "")),
		"edit":            own(msg(fakes.SlackDM, "im", `,"subtype":"message_changed"`)),
		"disconnect":      []byte(`{"type":"disconnect","reason":"refresh_requested"}`),
		"reaction":        own(`{"type":"reaction_added","channel":"` + fakes.SlackDM + `","channel_type":"im"}`),
	} {
		evs, err := slack.DMMessageCreated.Normalize(ctx, kit.RawPage{Status: 200, Body: body, Args: dmArgs, Streamed: true})
		if err != nil || len(evs) != 0 {
			t.Errorf("%s: %v, %d events", name, err, len(evs))
		}
	}
	for name, c := range map[string]kit.Ctx{
		"no ctx":            nil,
		"no account":        accountCtx{},
		"another workspace": accountCtx{account: "T0OTHERWS1:" + fakes.SlackUserID},
		"bad user":          accountCtx{account: fakes.SlackTeamID + ":nobody"},
	} {
		evs, err := slack.DMMessageCreated.Normalize(c, kit.RawPage{Status: 200, Body: own(msg(fakes.SlackDM, "im", "")), Args: dmArgs, Streamed: true})
		if !errors.Is(err, slack.ErrPage) || len(evs) != 0 {
			t.Errorf("%s: %v, %d events", name, err, len(evs))
		}
	}
}

// TestNormalizeThread: a replies page gives one message.created per reply of the source's thread, about the thread
// (subject slack.thread, the channel and the parent's ts), versioned by the reply's ts, oldest first; the parent,
// a message of another thread are skipped, one with a malformed ts is unusable. A page without the source's channel, ts or team is
// ErrPage.
func TestNormalizeThread(t *testing.T) {
	body := readPage(t, "replies.json")
	evs, err := slack.ThreadChanged.Normalize(nil, kit.RawPage{Status: 200, Body: body, Args: threadArgs})
	if err != nil {
		t.Fatal(err)
	}
	evs, lost := conformance.Usable(t, evs)
	if lost != 1 {
		t.Errorf("%d unusable replies, want 1", lost)
	}
	key := manifest.ItemKey(general, parent)
	checkUserEvents(t, slack.ItemThread, func(kit.Event) string { return key }, evs)
	if len(evs) != 3 {
		t.Fatalf("%d events, want the 3 replies", len(evs))
	}
	ids := map[string]bool{}
	for _, e := range goldenEvents(t, evs) {
		ids[e.ID] = true
	}
	if len(ids) != 3 {
		t.Error("replies of one thread must have distinct event ids")
	}
	testkit.GoldenJSON(t, "events/replies", goldenEvents(t, evs))
	for name, args := range map[string]map[string]any{
		"no ts":      {"channel": general, "team": fakes.SlackTeamID},
		"short ts":   {"channel": general, "ts": "1768469400.0001", "team": fakes.SlackTeamID},
		"no channel": {"ts": parent, "team": fakes.SlackTeamID},
		"no team":    {"channel": general, "ts": parent},
	} {
		if _, err := slack.ThreadChanged.Normalize(nil, kit.RawPage{Status: 200, Body: body, Args: args}); !errors.Is(err, slack.ErrPage) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := slack.ThreadChanged.Normalize(nil, kit.RawPage{Streamed: true, Body: body, Args: threadArgs}); !errors.Is(err, slack.ErrPage) {
		t.Error("a streamed page reached the thread kind")
	}
}

// FuzzNormalizeUserKinds: neither kind panics or emits a malformed event on any page; a refusal is ErrPage.
func FuzzNormalizeUserKinds(f *testing.F) {
	f.Add(readPage(f, "dm.json"))
	f.Add(readPage(f, "replies.json"))
	f.Add([]byte(`{"ok":true,"channel":"D0KELSODM1","messages":[{"ts":"1.000001","thread_ts":"1768469400.000100"}]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		for _, tc := range []struct {
			k    kit.WatchKind
			args map[string]any
			item string
		}{{slack.DMMessageCreated, dmArgs, slack.ItemDMMessage}, {slack.ThreadChanged, threadArgs, slack.ItemThread}} {
			evs, err := tc.k.Normalize(nil, kit.RawPage{Status: 200, Body: body, Args: tc.args})
			if err != nil {
				if !errors.Is(err, slack.ErrPage) || len(evs) != 0 {
					t.Fatalf("%v with %d events", err, len(evs))
				}
				continue
			}
			evs, _ = conformance.Usable(t, evs)
			for _, e := range evs {
				if e.Subject.Type != tc.item || e.Type != "message.created" || !strings.Contains(e.Subject.ID, ":") {
					t.Fatalf("event %+v", e)
				}
				if tc.item == slack.ItemThread && e.Subject.ID != manifest.ItemKey(general, parent) {
					t.Fatalf("thread event keyed %q", e.Subject.ID)
				}
			}
		}
	})
}

// userNormalizer adapts a kind's Normalize to the generic watch conformance, with the source's arguments.
func userNormalizer(k kit.WatchKind, args map[string]any) watch.Normalizer {
	return func(_ string, p watch.RawPage) ([]watch.Event, error) {
		evs, err := k.Normalize(nil, kit.RawPage{Status: p.Status, Header: p.Header, Body: p.Body, Args: args})
		if err != nil {
			return nil, err
		}
		out := make([]watch.Event, 0, len(evs))
		for _, e := range evs {
			out = append(out, watch.Event{Type: e.Type, ID: e.Subject.ID, Version: e.Version})
		}
		return out, nil
	}
}

// TestGenericWatchConformanceDM runs slack.dm.message.created's fan-out through pkg/pollspec against the fake at
// the slowest pace the chat cap allows: messages in the account's IM and group DM arrive once within the cap, a
// direct conversation opened during the run joins at the next poll and its first message arrives within the cap,
// and messages in channels are not reported. No request leaves the fence or the op's routes (the listing and the
// history are both routes of slack.dm.message.list).
func TestGenericWatchConformanceDM(t *testing.T) {
	env := fakes.Start(t)
	s := env.Slack.Script
	s.Advance(10 * time.Minute)
	t0 := s.Clock().Now()
	const newDM = "D0KELSONEW"
	changes := []fakes.Change{
		{At: t0.Add(5 * time.Second), Kind: fakes.ChangeMessage, Target: fakes.SlackDM, Data: map[string]any{"text": "ping", "user": fakes.SlackOutsiderID}},
		{At: t0.Add(17 * time.Second), Kind: fakes.ChangeMessage, Target: fakes.SlackGroupDM, Data: map[string]any{"text": "group ping", "user": fakes.SlackOutsiderID}},
		{At: t0.Add(20 * time.Second), Kind: fakes.ChangeMessage, Target: general, Data: map[string]any{"text": "a channel message"}},
		{At: t0.Add(61 * time.Second), Kind: fakes.ChangeMessage, Target: newDM, Data: map[string]any{"text": "first DM ever", "user": "U0NEWPERSN"}},
		{At: t0.Add(62 * time.Second), Kind: fakes.ChangeMessage, Target: fakes.SlackDM, Data: map[string]any{"text": "my answer"}},
	}
	opened := false
	rep := watch.Run(t, watch.Case{Manifest: loadManifest(t), Kind: slack.KindDMMessageCreated, Args: dmArgs,
		Client: env.Client(), Header: map[string]http.Header{"": {"Authorization": {"Bearer " + fakes.SlackUserViewToken}}},
		Script: s, Changes: changes, Prime: true,
		During: func(int) {
			// The conversation opens at the first poll from 40 s on, before its first message at 61 s whatever
			// the interval (the script drops a message for a conversation that doesn't exist yet).
			if !opened && !s.Clock().Now().Before(t0.Add(40*time.Second)) {
				env.Slack.AddDM(newDM, fakes.SlackUserID, "U0NEWPERSN")
				opened = true
			}
		},
		Expect: func(c fakes.Change) (watch.Event, bool) {
			return watch.Event{Type: "message.created", ID: manifest.ItemKey(c.Target, fakes.SlackTS(c.At))},
				c.Target != general
		},
		Normalize: userNormalizer(slack.DMMessageCreated, dmArgs)})
	if rep.Gaps != 0 || rep.Failures != 0 || rep.Events != 4 || !opened {
		t.Fatalf("report %+v (opened %v)", rep, opened)
	}
}

// TestGenericWatchConformanceThread runs slack.thread.changed against the fake: replies in the watched thread
// arrive once within the chat cap, keyed by the thread and versioned by the reply; replies in another thread and
// top-level messages are not reported; the parent, which the fake lists first on every page as Slack does, never
// comes as an event.
func TestGenericWatchConformanceThread(t *testing.T) {
	env := fakes.Start(t)
	s := env.Slack.Script
	s.Advance(10 * time.Minute)
	t0 := s.Clock().Now()
	other := "1768469520.000300" // the injection message, a parent of its own thread here
	changes := []fakes.Change{
		{At: t0.Add(4 * time.Second), Kind: fakes.ChangeComment, Target: general, ID: parent, Data: map[string]any{"text": "first reply", "user": fakes.SlackOutsiderID}},
		{At: t0.Add(9 * time.Second), Kind: fakes.ChangeComment, Target: general, ID: other, Data: map[string]any{"text": "another thread"}},
		{At: t0.Add(15 * time.Second), Kind: fakes.ChangeMessage, Target: general, Data: map[string]any{"text": "top level"}},
		{At: t0.Add(40 * time.Second), Kind: fakes.ChangeComment, Target: general, ID: parent, Data: map[string]any{"text": "second reply"}},
		{At: t0.Add(40*time.Second + time.Millisecond), Kind: fakes.ChangeComment, Target: general, ID: parent, Data: map[string]any{"text": "third", "bot_id": "B0CIBOT001"}},
	}
	rep := watch.Run(t, watch.Case{Manifest: loadManifest(t), Kind: slack.KindThreadChanged, Args: threadArgs,
		Client: env.Client(), Header: map[string]http.Header{"": {"Authorization": {"Bearer " + fakes.SlackUserViewToken}}},
		Script: s, Changes: changes, Prime: true,
		Expect: func(c fakes.Change) (watch.Event, bool) {
			return watch.Event{Type: "message.created", ID: manifest.ItemKey(general, parent), Version: fakes.SlackTS(c.At)},
				c.Kind == fakes.ChangeComment && c.ID == parent
		},
		Normalize: userNormalizer(slack.ThreadChanged, threadArgs)})
	if rep.Gaps != 0 || rep.Failures != 0 || rep.Events != 3 {
		t.Fatalf("report %+v", rep)
	}
}

// TestDMPagesNotSpoofable: the broker's channel member decides the key: a history answer naming another
// conversation under "channel" is overwritten by the fan-out before the normaliser sees it (pkg/pollspec), so an
// event is never keyed by what the service said.
func TestDMPagesNotSpoofable(t *testing.T) {
	var page map[string]any
	if err := json.Unmarshal(readPage(t, "dm.json"), &page); err != nil {
		t.Fatal(err)
	}
	page["channel"] = general
	b, _ := json.Marshal(page)
	evs, err := slack.DMMessageCreated.Normalize(nil, kit.RawPage{Status: 200, Body: b, Args: dmArgs})
	if err != nil {
		t.Fatal(err)
	}
	evs, _ = conformance.Usable(t, evs)
	for _, e := range evs {
		if e.Subject.ID != manifest.ItemKey(general, e.Version) {
			t.Fatalf("event keyed %q: the page's channel member is the key", e.Subject.ID)
		}
	}
}

// manyDMs opens n more direct conversations of the test user, each with its own peer, and returns their ids (they
// sort after the fixtures' conversations, so their turns come last).
func manyDMs(env *fakes.Env, n int) []string {
	var ids []string
	for i := range n {
		id := fmt.Sprintf("D0KELSOX%02d", i)
		env.Slack.AddDM(id, fakes.SlackUserID, fmt.Sprintf("U0PEER%04d", i))
		ids = append(ids, id)
	}
	return ids
}

// TestGenericWatchConformanceDMRecency: with far more direct conversations than a poll reads (27, 4 a poll),
// a message others send in any of them arrives within the chat cap, because the poll's recency search (to:me)
// lists its conversation first. Without recency the last ones would wait 7 polls for their turns.
func TestGenericWatchConformanceDMRecency(t *testing.T) {
	env := fakes.Start(t)
	s := env.Slack.Script
	s.Advance(10 * time.Minute)
	dms := manyDMs(env, 24)
	t0 := s.Clock().Now()
	var changes []fakes.Change
	for i, at := range []int{5, 40, 41, 75, 130} {
		dm := dms[len(dms)-1-i*3]
		changes = append(changes, fakes.Change{At: t0.Add(time.Duration(at) * time.Second), Kind: fakes.ChangeMessage,
			Target: dm, Data: map[string]any{"text": fmt.Sprintf("news %d", i), "user": fmt.Sprintf("U0PEER%04d", len(dms)-1-i*3)}})
	}
	rep := watch.Run(t, watch.Case{Manifest: loadManifest(t), Kind: slack.KindDMMessageCreated, Args: dmArgs,
		Client: env.Client(), Header: map[string]http.Header{"": {"Authorization": {"Bearer " + fakes.SlackUserViewToken}}},
		Script: s, Changes: changes, Prime: true,
		Expect: func(c fakes.Change) (watch.Event, bool) {
			return watch.Event{Type: "message.created", ID: manifest.ItemKey(c.Target, fakes.SlackTS(c.At))}, true
		},
		Normalize: userNormalizer(slack.DMMessageCreated, dmArgs)})
	if rep.Gaps != 0 || rep.Failures != 0 || rep.Events != len(changes) {
		t.Fatalf("report %+v", rep)
	}
}

// TestGenericWatchConformanceDMRecencyRefused: when the recency search is rate-limited or refused, the
// fan-out's turns still deliver every message exactly once, within a cycle of turns (27 conversations, 4 a poll),
// and no poll fails or reports a gap.
func TestGenericWatchConformanceDMRecencyRefused(t *testing.T) {
	for _, fault := range []string{"ratelimited", "missing_scope"} {
		t.Run(fault, func(t *testing.T) {
			env := fakes.Start(t)
			s := env.Slack.Script
			s.Advance(10 * time.Minute)
			dms := manyDMs(env, 24)
			env.Slack.SetSearchFault(fault)
			t0 := s.Clock().Now()
			var changes []fakes.Change
			for i, at := range []int{5, 40, 41, 75} {
				dm := dms[len(dms)-1-i*5]
				changes = append(changes, fakes.Change{At: t0.Add(time.Duration(at) * time.Second), Kind: fakes.ChangeMessage,
					Target: dm, Data: map[string]any{"text": fmt.Sprintf("news %d", i), "user": fmt.Sprintf("U0PEER%04d", len(dms)-1-i*5)}})
			}
			rep := watch.Run(t, watch.Case{Manifest: loadManifest(t), Kind: slack.KindDMMessageCreated, Args: dmArgs,
				Client: env.Client(), Header: map[string]http.Header{"": {"Authorization": {"Bearer " + fakes.SlackUserViewToken}}},
				Script: s, Changes: changes, Prime: true, Tail: 10 * time.Minute, Within: 9 * 30 * time.Second,
				Expect: func(c fakes.Change) (watch.Event, bool) {
					return watch.Event{Type: "message.created", ID: manifest.ItemKey(c.Target, fakes.SlackTS(c.At))}, true
				},
				Normalize: userNormalizer(slack.DMMessageCreated, dmArgs)})
			if rep.Gaps != 0 || rep.Failures != 0 || rep.Events != len(changes) {
				t.Fatalf("report %+v", rep)
			}
		})
	}
}
