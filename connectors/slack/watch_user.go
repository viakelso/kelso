package slack

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// The watch kinds of a user's view:
//
//	slack.dm.message.created  new messages in every direct conversation of the account: message.created (chat)
//	slack.thread.changed      new replies in one thread: message.created (chat)
//
// slack.dm.message.created is a fan-out poll (manifest each, pkg/pollspec): each poll lists the account's IMs and
// group DMs (conversations.list, types im and mpim), searches the account's recent direct messages (each.first,
// slack.search.messages, to:me) and reads up to each.max (4) of them: those with news first, the rest in turns, so a new
// direct conversation joins without a new watch. The broker writes the conversation it asked for into each page
// it delivers ("channel"), replacing whatever the service sent there; Normalize keys every message by that member
// and the ts, and the event's item carries it (so data rules scoped to a conversation apply). Its arguments are
// only the connection's workspace ({"team": "T…"}): the source is the account's.
//
// Cost: each poll is one listing, one search and one conversations.history call per conversation read (6 requests
// at most), from the history rate group: a DM source at its 30 s cap is polled about every 22 s and needs 0.27 of
// the group's 0.415 requests a second, which leaves room for 3 channel watches at their caps. With more than 4 direct
// conversations the ones without news take turns: each is read every ceil(n / 4) polls at best, later but without
// loss.
//
// Real time (slack 1.10.0): the socket-mode stream also feeds the kind, when the connection holds the Slack app's
// app-level token in its stream slot and the app subscribes to message.im and message.mpim on behalf of users. The
// broker passes an envelope to the source only when its first authorization names the connection's own account
// (the manifest's stream_match: account, team, channel_type im or mpim), so a DM source never gets another user's
// direct messages from the socket the app's connections share. A streamed page is one envelope; Normalize checks
// again that an authorization names the connection's team and user (else ErrForeignWorkspace) and that the event
// is a message in a direct conversation, and gives it the same subject id and version as the poll does, so the
// message the backstop poll reads again is the same event. Thread replies in direct conversations arrive over the
// stream only. The poll keeps its cadence beside the stream (keep_cadence): the broker can't see whether the app
// subscribes to user events, and the poll is all the kind has without them.
//
// slack.thread.changed polls one thread (conversations.replies) for replies after its since cursor. Slack lists
// the thread's parent first on every page, whatever oldest says; the cursor's floor rule (manifest cursor.floor)
// drops it, so it neither sets the cursor back nor comes again. Each reply is a message.created event about the
// thread: its subject is the thread (slack.thread, the channel and the parent's ts), its version the reply's ts,
// its item the reply. The watch takes the thread by id ({"channel": "C…", "ts": "…"}); an app creates one for each
// thread the account is in (it posted, replied or was mentioned there).

// Kinds and item types.
const (
	KindDMMessageCreated = "slack.dm.message.created"
	ItemDMMessage        = "slack.dm.message"
	KindThreadChanged    = "slack.thread.changed"
	ItemThread           = "slack.thread"
)

// DMMessageCreated is the slack.dm.message.created watch kind; ThreadChanged the slack.thread.changed one.
var (
	DMMessageCreated kit.WatchKind = dmWatch{}
	ThreadChanged    kit.WatchKind = threadWatch{}
)

type (
	dmWatch     struct{}
	threadWatch struct{}
)

const dmArgsSchema = `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
	`"properties":{"team":{"type":"string","pattern":"^[TE][A-Z0-9]{6,23}$",` +
	`"description":"The connection's workspace; filled in from the connection, and refused if it names another."}},` +
	`"additionalProperties":false}`

const threadArgsSchema = `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
	`"properties":{"channel":{"type":"string","pattern":"^[CGD][A-Z0-9]{6,23}$",` +
	`"description":"Conversation id of the thread: C…, G… or D…."},` +
	`"ts":{"type":"string","pattern":"^[1-9][0-9]{0,11}[.][0-9]{6}$","description":"The thread's parent message (its ts)."},` +
	`"team":{"type":"string","pattern":"^[TE][A-Z0-9]{6,23}$",` +
	`"description":"The connection's workspace; filled in from the connection, and refused if it names another."}},` +
	`"required":["channel","ts"],"additionalProperties":false}`

func (dmWatch) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: KindDMMessageCreated, Op: "slack.dm.message.list@1", Item: ItemDMMessage,
		Args: json.RawMessage(dmArgsSchema), Events: []string{"message.created"}}
}

func (threadWatch) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: KindThreadChanged, Op: "slack.thread.get@1", Item: ItemThread,
		Args: json.RawMessage(threadArgsSchema), Events: []string{"message.created"}}
}

// workspaceArg checks args' keys against allowed and adds the connection's workspace as team.
func workspaceArg(ctx kit.Ctx, args map[string]any, allowed ...string) (string, error) {
	for k := range args {
		if k != "team" && !slices.Contains(allowed, k) {
			return "", invalidArg("unknown watch argument; the arguments are " + strings.Join(append([]string{"team"}, allowed...), ", "))
		}
	}
	team := connectionTeam(ctx)
	if team == "" {
		return "", errWorkspaceUnknown
	}
	if t, present := args["team"]; present && t != team {
		return "", invalidArg("team is the connection's workspace and can't name another")
	}
	return team, nil
}

// dmSince is the oldest of slack.dm.message.list's input for the watch: the op requires one, and a watch reads
// from its start window on, which policy can't know at creation; the epoch stands for "any".
const dmSince = "0.000000"

// OpInput is slack.dm.message.list's input for the watch (kit.WatchOpInput): no team (the connection's workspace),
// and the oldest the op requires.
func (dmWatch) OpInput(map[string]any) map[string]any {
	return map[string]any{"oldest": dmSince}
}

// OpInput is slack.thread.get's input for the watch (kit.WatchOpInput): the channel and the thread's ts, without
// the team.
func (threadWatch) OpInput(args map[string]any) map[string]any {
	return map[string]any{"channel": args["channel"], "ts": args["ts"]}
}

// Canonicalize accepts {} (or the connection's own team) and returns {"team": "T…"}.
func (dmWatch) Canonicalize(ctx kit.Ctx, args map[string]any) (map[string]any, error) {
	team, err := workspaceArg(ctx, args)
	if err != nil {
		return nil, err
	}
	return map[string]any{"team": team}, nil
}

// Canonicalize accepts {"channel": id, "ts": ts} with Slack's one ts spelling and adds the workspace.
func (threadWatch) Canonicalize(ctx kit.Ctx, args map[string]any) (map[string]any, error) {
	team, err := workspaceArg(ctx, args, "channel", "ts")
	if err != nil {
		return nil, err
	}
	ch, _ := args["channel"].(string)
	ts, _ := args["ts"].(string)
	if !channelID.MatchString(ch) {
		return nil, invalidArg("channel is a conversation id (C…, G… or D…); names and user ids are not resolved")
	}
	if !messageTS.MatchString(ts) {
		return nil, invalidArg("ts is the parent message's ts, as Slack writes it (six fraction digits)")
	}
	return map[string]any{"channel": ch, "ts": ts, "team": team}, nil
}

// historyPage is a polled conversations.history or conversations.replies answer.
type historyPage struct {
	OK       bool              `json:"ok"`
	Channel  json.RawMessage   `json:"channel"`
	Messages []json.RawMessage `json:"messages"`
}

func decodeHistory(page kit.RawPage) (historyPage, error) {
	var h historyPage
	if page.Status != 0 && (page.Status < 200 || page.Status > 299) {
		return h, ErrPage
	}
	if err := json.Unmarshal(bytes.TrimSpace(page.Body), &h); err != nil || !h.OK {
		return h, ErrPage
	}
	return h, nil
}

// Normalize turns one fan-out page (a conversation's history with the broker's "channel") into message.created
// events about direct messages, oldest first. A page without a usable channel member, or without the source's
// team, is ErrPage. A streamed page is one socket-mode envelope (normalizeDMEnvelope).
func (dmWatch) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	if page.Status == 304 {
		return nil, nil
	}
	team, _ := page.Args["team"].(string)
	if !teamID.MatchString(team) {
		return nil, ErrPage
	}
	if page.Streamed || looksStreamed(page.Body) {
		user, ok := streamUser(ctx, team)
		if !ok {
			return nil, ErrPage // the connection's account decides
		}
		return normalizeDMEnvelope(page.Body, team, user)
	}
	h, err := decodeHistory(page)
	if err != nil {
		return nil, err
	}
	var ch string
	if json.Unmarshal(h.Channel, &ch) != nil || !channelID.MatchString(ch) {
		return nil, ErrPage
	}
	events := make([]kit.Event, 0, len(h.Messages))
	for _, r := range slices.Backward(h.Messages) { // history is newest first
		var m slackMessage
		if json.Unmarshal(r, &m) != nil {
			events = append(events, kit.UnusableItem())
			continue
		}
		if ev, ok := messageEvent(ch, m); ok {
			if !ev.Unusable {
				ev.Subject.Type = ItemDMMessage
			}
			events = append(events, ev)
		}
	}
	return events, nil
}

// directTypes are the channel_type values of a message event in a direct conversation.
var directTypes = []string{"im", "mpim"}

// normalizeDMEnvelope handles one socket-mode envelope for the DM source of user in workspace team. An envelope no
// authorization names that user in that workspace for, or without a well-formed app id, is ErrForeignWorkspace;
// an event that isn't a message in a direct conversation (channel_type im or mpim; the id's prefix doesn't decide:
// a group DM's id may start with G or, for newer ones, C) is no change.
func normalizeDMEnvelope(body []byte, team, user string) ([]kit.Event, error) {
	var env struct {
		Type    string `json:"type"`
		Payload struct {
			Authorizations json.RawMessage `json:"authorizations"`
			APIAppID       string          `json:"api_app_id"`
			Event          json.RawMessage `json:"event"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(body), &env); err != nil {
		return nil, ErrPage
	}
	if env.Type != "events_api" {
		return nil, nil
	}
	p := env.Payload
	if !appID.MatchString(p.APIAppID) || !namedFor(p.Authorizations, team, user) {
		return nil, ErrForeignWorkspace
	}
	if len(p.Event) == 0 {
		return nil, nil
	}
	var ev struct {
		slackMessage
		Channel     string `json:"channel"`
		ChannelType string `json:"channel_type"`
	}
	err := json.Unmarshal(p.Event, &ev)
	if ev.Type != "message" || !slices.Contains(directTypes, ev.ChannelType) ||
		!channelID.MatchString(ev.Channel) {
		return nil, nil
	}
	if err != nil {
		return []kit.Event{kit.UnusableItem()}, nil
	}
	e, ok := messageEvent(ev.Channel, ev.slackMessage)
	if !ok {
		return nil, nil
	}
	if !e.Unusable {
		e.Subject.Type = ItemDMMessage
	}
	return []kit.Event{e}, nil
}

// Normalize turns one conversations.replies page of the source's thread into message.created events, one per
// reply, oldest first. The parent (or a message of another thread) is no change. A page without the source's
// channel, ts and team is ErrPage.
func (threadWatch) Normalize(_ kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	if page.Status == 304 {
		return nil, nil
	}
	ch, _ := page.Args["channel"].(string)
	parent, _ := page.Args["ts"].(string)
	team, _ := page.Args["team"].(string)
	if page.Streamed || !channelID.MatchString(ch) || !messageTS.MatchString(parent) || !teamID.MatchString(team) {
		return nil, ErrPage
	}
	h, err := decodeHistory(page)
	if err != nil {
		return nil, err
	}
	events := make([]kit.Event, 0, len(h.Messages))
	for _, r := range h.Messages { // replies are oldest first
		var m slackMessage
		if json.Unmarshal(r, &m) != nil {
			events = append(events, kit.UnusableItem())
			continue
		}
		if m.ThreadTS != parent || m.TS == parent {
			continue
		}
		ev, ok := messageEvent(ch, m)
		if !ok {
			continue
		}
		if !ev.Unusable {
			ev.Subject.Type, ev.Subject.ID = ItemThread, itemKey(ch, parent)
		}
		events = append(events, ev)
	}
	slices.SortStableFunc(events, func(a, b kit.Event) int { return a.Time.Compare(b.Time) })
	return events, nil
}
