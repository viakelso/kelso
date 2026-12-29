package slack_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/pkg/manifest"
)

// envelope is a socket-mode envelope of event in the general channel, delivered for the bot's installation.
func envelope(event string) []byte {
	return []byte(`{"envelope_id":"e9","type":"events_api","payload":{"type":"event_callback","team_id":"` + fakes.SlackTeamID +
		`","api_app_id":"A0KELSOAPP","authorizations":[{"team_id":"` + fakes.SlackTeamID + `","user_id":"` + fakes.SlackBotUserID +
		`","is_bot":true}],"event":` + event + `}}`)
}

// slack.message.mentioned (chat actors step 6): the manifest's kind is slack.message.created's poll with the
// connector's filter, and the connector registers it.
func TestMentionSection(t *testing.T) {
	m := withWatches(t)
	w, ok := m.Watches[slack.KindMentionCreated]
	if !ok {
		t.Fatal("no slack.message.mentioned in the manifest")
	}
	s := slack.MentionCreated.Spec()
	if s.Kind != slack.KindMentionCreated || s.Op != w.Op || s.Item != manifest.ItemType(s.Kind) ||
		w.StreamMatch == nil || w.StreamMatch.Account == "" || !w.StreamMatch.KeepCadence || w.StreamMatch.Where != nil {
		t.Fatalf("spec %+v, manifest %+v", s, w)
	}
	if mc := m.Watches[slack.KindMessageCreated]; !jsonEqual(t, mc.Request, w.Request) || mc.RateGroup != w.RateGroup {
		t.Fatalf("the poll differs from slack.message.created's")
	}
}

func jsonEqual(t *testing.T, a, b any) bool {
	t.Helper()
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// Only messages that mention the connection's own user are kept, polled or streamed; an app_mention event is the
// message it reports (one event id), a channel-wide mention or another user's isn't the account's.
func TestNormalizeMentions(t *testing.T) {
	bot := fakes.SlackBotUserID
	history := []byte(`{"ok":true,"messages":[
		{"type":"message","user":"U0KELSOUSR","text":"<@` + bot + `> deploy please","ts":"1768470300.000300"},
		{"type":"message","user":"U0KELSOUSR","text":"<!here> lunch","ts":"1768470240.000200"},
		{"type":"message","user":"U0KELSOUSR","text":"<@U0SOMEONE1> and <@` + bot + `|kelso-bot> look","ts":"1768470180.000100"},
		{"type":"message","user":"U0KELSOUSR","text":"<@` + bot + `X> not us","ts":"1768470120.000050"}]}`)
	evs, err := slack.MentionCreated.Normalize(botCtx, kit.RawPage{Body: history, Args: generalArgs})
	if err != nil || len(evs) != 2 || evs[0].Version != "1768470180.000100" || evs[1].Version != "1768470300.000300" {
		t.Fatalf("polled: %v %+v", err, evs)
	}
	all, _ := slack.MessageCreated.Normalize(botCtx, kit.RawPage{Body: history, Args: generalArgs})
	if len(all) != 4 {
		t.Fatalf("slack.message.created keeps every message: %d", len(all))
	}

	mention := `{"type":"app_mention","channel":"` + general + `","user":"U0KELSOUSR","text":"<@` + bot + `> hi","ts":"1768470360.000400","event_ts":"1768470360.000400"}`
	message := strings.Replace(strings.Replace(mention, `"app_mention"`, `"message"`, 1), `"user"`, `"channel_type":"channel","user"`, 1)
	var ids []string
	for _, ev := range []string{mention, message} {
		evs, err := slack.MentionCreated.Normalize(botCtx, kit.RawPage{Streamed: true, Body: envelope(ev), Args: generalArgs})
		if err != nil || len(evs) != 1 || evs[0].Type != "message.created" {
			t.Fatalf("streamed %s: %v %+v", ev, err, evs)
		}
		ids = append(ids, evs[0].Subject.ID+"@"+evs[0].Version)
	}
	if ids[0] != ids[1] {
		t.Fatalf("app_mention and its message differ: %v", ids)
	}
	for name, ev := range map[string]string{
		"another user":    strings.Replace(mention, "<@"+bot+">", "<@U0SOMEONE1>", 1),
		"another channel": strings.Replace(mention, general, "C0OTHERCH1", 1),
		"a DM message":    strings.Replace(message, `"channel_type":"channel"`, `"channel_type":"im"`, 1),
	} {
		if evs, err := slack.MentionCreated.Normalize(botCtx, kit.RawPage{Streamed: true, Body: envelope(ev), Args: generalArgs}); err != nil || len(evs) != 0 {
			t.Errorf("%s: %v %+v", name, err, evs)
		}
	}
	// slack.message.created never takes an app_mention: the message event reports it.
	if evs, err := slack.MessageCreated.Normalize(botCtx, kit.RawPage{Streamed: true, Body: envelope(mention), Args: generalArgs}); err != nil || len(evs) != 0 {
		t.Errorf("slack.message.created took an app_mention: %v %+v", err, evs)
	}
	// Without the connection's user nothing can be filtered: the page is refused, never passed whole.
	if evs, err := slack.MentionCreated.Normalize(accountCtx{}, kit.RawPage{Body: history, Args: generalArgs}); !errors.Is(err, slack.ErrPage) || len(evs) != 0 {
		t.Errorf("no account: %v %+v", err, evs)
	}
}

// The arguments are slack.message.created's; a connection whose user isn't known yet can't watch its mentions.
func TestCanonicalizeMentions(t *testing.T) {
	got, err := slack.MentionCreated.Canonicalize(botCtx, map[string]any{"channel": general})
	if err != nil || got["channel"] != general || got["team"] != fakes.SlackTeamID || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := slack.MentionCreated.Canonicalize(accountCtx{account: fakes.SlackTeamID}, map[string]any{"channel": general}); err == nil {
		t.Fatal("a connection without its user")
	}
}
