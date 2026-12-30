package slack_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/pkg/manifest"
)

// personCtx is a person's connection (the fixtures' user).
var personCtx = accountCtx{account: fakes.SlackTeamID + ":" + fakes.SlackUserID}

// personArgs are the account-wide mention kind's canonical arguments for personCtx.
var personArgs = map[string]any{"team": fakes.SlackTeamID, "user": fakes.SlackUserID}

// personEnvelope is a socket-mode envelope of event delivered for the person's installation.
func personEnvelope(event string) []byte {
	return []byte(`{"envelope_id":"e9","type":"events_api","payload":{"type":"event_callback","team_id":"` + fakes.SlackTeamID +
		`","api_app_id":"A0KELSOAPP","authorizations":[{"team_id":"` + fakes.SlackTeamID + `","user_id":"` + fakes.SlackUserID +
		`","is_bot":false}],"event":` + event + `}}`)
}

// slack.message.mention_created: the manifest polls the account's search for its mentions, keyed by channel, and
// matches the socket's envelopes by the connection's installation and user.
func TestAccountMentionSection(t *testing.T) {
	m := withWatches(t)
	w, ok := m.Watches[slack.KindAccountMentionCreated]
	if !ok {
		t.Fatal("no slack.message.mention_created in the manifest")
	}
	s := slack.AccountMentionCreated.Spec()
	if s.Kind != slack.KindAccountMentionCreated || s.Op != w.Op || s.Item != manifest.ItemType(s.Kind) ||
		w.Item.Scope != "/channel/id" || w.Cursor.Order != manifest.OrderDescending || w.RateGroup != "search" ||
		w.StreamMatch == nil || w.StreamMatch.Account == "" || w.StreamMatch.Targets["user"] == "" || !w.StreamMatch.KeepCadence {
		t.Fatalf("spec %+v, manifest %+v", s, w)
	}
	if !manifest.SourcesAtCapFits(m, "search") {
		t.Error("sources_at_cap doesn't fit the search group")
	}
	g := m.RateGroups["search"]
	g.SourcesAtCap++
	m.RateGroups["search"] = g
	if manifest.SourcesAtCapFits(m, "search") {
		t.Error("search's sources_at_cap is not the most that fits")
	}
}

// A search answer's matches that mention the person become events of their own channels, oldest first, with the
// event id slack.message.created gives the same message; others are skipped, and one
// without its channel is unusable. A streamed message of any conversation
// that mentions the person is kept; one delivered for another installation is foreign.
func TestNormalizeAccountMentions(t *testing.T) {
	u := fakes.SlackUserID
	search := []byte(`{"ok":true,"messages":{"total":3,"matches":[
		{"type":"message","user":"U0SOMEONE1","text":"<@` + u + `> deploy please","ts":"1768470300.000300","channel":{"id":"` + general + `","name":"general"}},
		{"type":"message","user":"U0SOMEONE1","text":"about ` + u + `, not a mention","ts":"1768470240.000200","channel":{"id":"` + general + `"}},
		{"type":"message","user":"U0SOMEONE1","text":"<@` + u + `|alex> look","ts":"1768470300.000300","channel":{"id":"C0OTHERCH1"}},
		{"type":"message","user":"U0SOMEONE1","text":"<@` + u + `> no channel","ts":"1768470100.000100"}]}}`)
	evs, err := slack.AccountMentionCreated.Normalize(personCtx, kit.RawPage{Body: search, Args: personArgs})
	evs, lost := conformance.Usable(t, evs)
	if err != nil || len(evs) != 2 || lost != 1 {
		t.Fatalf("polled: %v %+v, %d unusable", err, evs, lost)
	}
	if evs[0].Subject.ID != "C0OTHERCH1:1768470300.000300" || evs[1].Subject.ID != general+":1768470300.000300" {
		t.Errorf("subjects %q %q: keyed by each match's channel", evs[0].Subject.ID, evs[1].Subject.ID)
	}
	history := []byte(`{"ok":true,"messages":[{"type":"message","user":"U0SOMEONE1","text":"<@` + u + `> deploy please","ts":"1768470300.000300"}]}`)
	chev, err := slack.MessageCreated.Normalize(personCtx, kit.RawPage{Body: history, Args: map[string]any{"channel": general, "team": fakes.SlackTeamID}})
	if err != nil || len(chev) != 1 || chev[0].Subject != evs[1].Subject || chev[0].Version != evs[1].Version {
		t.Errorf("the channel kind's event %+v differs from the mention's %+v", chev, evs[1])
	}

	msg := `{"type":"message","channel":"` + fakes.SlackDM + `","channel_type":"im","user":"U0SOMEONE1","text":"<@` + u + `> hi","ts":"1768470360.000400"}`
	if evs, err := slack.AccountMentionCreated.Normalize(personCtx, kit.RawPage{Streamed: true, Body: personEnvelope(msg), Args: personArgs}); err != nil || len(evs) != 1 {
		t.Fatalf("streamed: %v %+v", err, evs)
	}
	other := strings.Replace(msg, "<@"+u+">", "<@U0SOMEONE1>", 1)
	if evs, err := slack.AccountMentionCreated.Normalize(personCtx, kit.RawPage{Streamed: true, Body: personEnvelope(other), Args: personArgs}); err != nil || len(evs) != 0 {
		t.Errorf("another user's mention: %v %+v", err, evs)
	}
	if _, err := slack.AccountMentionCreated.Normalize(personCtx, kit.RawPage{Streamed: true, Body: envelope(msg), Args: personArgs}); !errors.Is(err, slack.ErrForeignWorkspace) {
		t.Errorf("an envelope for the bot's installation: %v", err)
	}
	// The source's user must be the connection's: a page of another user's source is refused.
	if _, err := slack.AccountMentionCreated.Normalize(botCtx, kit.RawPage{Body: search, Args: personArgs}); !errors.Is(err, slack.ErrPage) {
		t.Errorf("another connection's user: %v", err)
	}
}

// The arguments are the connection's workspace and user, filled in; another user is refused.
func TestCanonicalizeAccountMentions(t *testing.T) {
	got, err := slack.AccountMentionCreated.Canonicalize(personCtx, map[string]any{})
	if err != nil || got["team"] != fakes.SlackTeamID || got["user"] != fakes.SlackUserID || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := slack.AccountMentionCreated.Canonicalize(personCtx, map[string]any{"user": "U0SOMEONE1"}); err == nil {
		t.Error("another user's mentions")
	}
	if _, err := slack.AccountMentionCreated.Canonicalize(personCtx, map[string]any{"channel": general}); err == nil {
		t.Error("a channel")
	}
	if in := slack.AccountMentionCreated.(kit.WatchOpInput).OpInput(got); in["mentions"] != fakes.SlackUserID {
		t.Errorf("op input %v", in)
	}
}

// Every search user of the app shares the search group (1.15.0): slack.dm.message.created's recency search is
// charged there, one request a poll, not to history, and calls of slack.search.messages draw from it too. The
// group's sources_at_cap holds for every mix of DM and mention sources at their caps (each needs at most the DM
// kind's 1/22 a second), and one more source of the hungrier kind would not fit Slack's Tier 2 limit.
func TestSearchGroupSharedBySearchUsers(t *testing.T) {
	m := withWatches(t)
	dm, mention := m.Watches[slack.KindDMMessageCreated], m.Watches[slack.KindAccountMentionCreated]
	if dm.Each == nil || dm.Each.First == nil || dm.Each.First.RateGroup != "search" || manifest.FirstRateGroup(dm) != "search" {
		t.Fatalf("dm recency search not charged to search: %+v", dm.Each)
	}
	if h, s := manifest.GroupRequests(dm, "history"), manifest.GroupRequests(dm, "search"); h != dm.RequestsPerPoll-1 || s != 1 {
		t.Errorf("dm requests: history %d, search %d", h, s)
	}
	for _, o := range m.Ops {
		if o.ID == "slack.search.messages" && o.RateGroup != "search" {
			t.Errorf("slack.search.messages calls draw from %q", o.RateGroup)
		}
	}
	g := m.RateGroups["search"]
	need := func(w manifest.WatchSpec) float64 {
		c, ok := manifest.KindCap(w)
		if !ok {
			t.Fatalf("no cap for %s", w.Op)
		}
		return manifest.GroupPollRate(w, "search", c, time.Duration(w.Cadence.MaxS)*time.Second)
	}
	budget := g.PollShare * g.RPS
	for nDM := 0; nDM <= g.SourcesAtCap; nDM++ {
		if total := float64(nDM)*need(dm) + float64(g.SourcesAtCap-nDM)*need(mention); total > budget {
			t.Errorf("%d DM and %d mention sources need %.3f/s of search's %.3f", nDM, g.SourcesAtCap-nDM, total, budget)
		}
	}
	if float64(g.SourcesAtCap+1)*max(need(dm), need(mention)) <= budget {
		t.Errorf("search's sources_at_cap %d is not the most that fits", g.SourcesAtCap)
	}
	if !manifest.SourcesAtCapFits(m, "search") || !manifest.SourcesAtCapFits(m, "history") {
		t.Error("sources_at_cap doesn't fit search or history")
	}
}
