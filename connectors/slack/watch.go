package slack

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// The watch kind (09 Watch specs, 23 Per connector). The broker polls a channel's history with the manifest's poll
// spec and holds the socket-mode stream; it runs no code of this package. The gateway calls Canonicalize when a
// watch is created and Normalize on each page of an accepted batch.
//
//	slack.message.created  new messages in one channel: message.created (chat; 30 s polled, about 1 s streamed)
//
// The canonical arguments are the channel and the connection's workspace (team): {"channel": "C…", "team": "T…"}.
// The team comes from the connection's pinned account (kit.Connection.Account, "T…:U…"), never from the caller, so
// both the broker's stream filter (the stream's targets) and Normalize can tell another workspace's envelope.
//
// Two kinds of page reach Normalize, and both need the source's arguments (kit.RawPage.Args); a page without them
// is ErrPage, never keyed by what the page itself says:
//
//   - a poll page: a conversations.history answer ({"ok": true, "messages": [...]}, newest first), which doesn't
//     name its channel;
//   - a streamed page: one socket-mode envelope as Slack pushed it ({"envelope_id", "type": "events_api",
//     "payload": {"team_id", "api_app_id", "authorizations", "event": {"type": "message", "channel", ...}}}),
//     already filtered by the broker on its targets. An envelope delivered for another workspace is
//     ErrForeignWorkspace (the intake counts it); one for another channel, of another type (hello, disconnect) or
//     an event other than a message is no change. A page is an envelope when it is marked Streamed, or when it has
//     no "ok" and has an envelope's "type" or "envelope_id" (the batch wire doesn't mark streamed pages yet).
//
// Slack Connect: in a channel shared with another organisation, payload.team_id may be the workspace that hosts
// the channel, not the connected one. Which installation an event was delivered for is in payload.authorizations
// (the installation the event is visible to: team_id, user_id, enterprise_id) and in payload.context_team_id (the
// workspace through which the channel is seen). Authorizations decide: when they carry a team_id, an envelope
// belongs to the source's workspace only if one of them is it, whatever team_id and context_team_id say (an app
// installed in two workspaces gets a shared channel's event for either installation, on one socket). Only an
// envelope whose authorizations carry no team_id falls back to team_id or context_team_id. The broker's stream
// target is the first authorization's team_id, so it filters the same way. Slack's docs:
// https://docs.slack.dev/apis/events-api/ and https://docs.slack.dev/enterprise/developing-for-enterprise-orgs/.
//
// A message's ts is unique only within its channel, so an event's subject id is the item key of the channel and the
// ts (manifest.ItemKey; the read op's identity is scoped by channel), and its version is the ts: the same message
// polled and streamed gives one event id. Edits, deletions and thread bookkeeping (message_changed, message_deleted,
// message_replied) are not creations and are skipped; the kind reports no deletions (watch_change.go does). A message
// with a subtype this package doesn't know (a channel join, a topic change, a future subtype) is still a
// message.created, with "subtype" in changes and the subtype in the item. The connection's own posts come back as
// events too (the actor is its bot or user id): an app that answers messages must skip its own.
//
// Thread replies arrive only while the stream is up. History lists top-level messages and replies also sent to the
// channel (thread_broadcast); a reply that stays in its thread is in no history page, so without the stream
// credential, or while the socket is down, it is never reported, and the reconcile poll can't catch it up. Slack
// keeps no resume point for a socket, so the broker marks the first batch after the stream was down or missing as a
// gap: a subscriber learns that replies may be missing.
//
// Conversations: a public or private channel (C…, G…). A direct message (D…) is refused: reading one needs the
// im:history scope and the message.im event, which the manifest doesn't ask for. A group DM is a G… id that can't
// be told from a private channel without a lookup; it needs mpim:history and message.mpim, also not asked for, so
// its watch fails with missing_scope (source.failing).

// KindMessageCreated is the watch kind's name; ItemMessage its item type (slack.message.list's identity type).
const (
	KindMessageCreated = "slack.message.created"
	ItemMessage        = "slack.message"
)

// ErrPage is returned by Normalize for a page the poll spec or the stream can't have produced: not JSON, a failed
// status, ok:false, or a page without valid source arguments (channel and team). Messages that don't parse are
// skipped instead.
var ErrPage = errors.New("slack: a watch page is not a history page or a socket-mode envelope of the source")

// ErrForeignWorkspace is returned by Normalize for a streamed envelope delivered for another installation (its
// authorizations name other workspaces; without authorizations, neither team_id nor context_team_id is the
// source's; for slack.dm.message.created, no authorization names the connection's own user), or that names no app
// (payload.api_app_id): Slack delivers an app's events to any socket of the app, in every workspace it is installed
// in and for every user who installed it. The intake counts it with this reason; it carries no content.
var ErrForeignWorkspace = errors.New("slack: a streamed envelope of another workspace or without its app")

// Watches returns the connector's watch kinds, as the manifest's watches section has them.
func Watches() []kit.WatchKind {
	return []kit.WatchKind{MessageCreated, DMMessageCreated, ThreadChanged, MentionCreated, AccountMentionCreated,
		MessageChanged, MessageReacted, AccountMessageChanged, AccountMessageReacted}
}

// MessageCreated is the slack.message.created watch kind.
var MessageCreated kit.WatchKind = messageWatch{}

type messageWatch struct{}

// watchArgsSchema is the watch arguments' JSON Schema: one channel, by id; team is filled from the connection.
const watchArgsSchema = `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
	`"properties":{"channel":{"type":"string","pattern":"^[CG][A-Z0-9]{6,23}$",` +
	`"description":"Channel id: C… or G… (public or private channel). Names, user ids and direct messages (D…) are refused."},` +
	`"team":{"type":"string","pattern":"^[TE][A-Z0-9]{6,23}$",` +
	`"description":"The connection's workspace; filled in from the connection, and refused if it names another."}},` +
	`"required":["channel"],"additionalProperties":false}`

// teamID is a workspace (T…) or organisation (E…) id.
var teamID = regexp.MustCompile(`^[TE][A-Z0-9]{6,23}$`)

// appID is a Slack app id.
var appID = regexp.MustCompile(`^A[A-Z0-9]{6,23}$`)

func (messageWatch) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: KindMessageCreated, Op: "slack.message.list@1", Item: ItemMessage,
		Args: json.RawMessage(watchArgsSchema), Events: []string{"message.created"}}
}

// connectionTeam is the workspace of the connection's pinned account ("T…:U…"), or "" while it isn't known.
func connectionTeam(ctx kit.Ctx) string {
	if ctx == nil {
		return ""
	}
	team, _, ok := strings.Cut(ctx.Connection().Account, ":")
	if !ok || !teamID.MatchString(team) {
		return ""
	}
	return team
}

// OpInput is slack.message.list's input for the watch (kit.WatchOpInput): the channel. The team scopes the source to
// the connection's workspace, which the op's connection already is; the op takes no team.
func (messageWatch) OpInput(args map[string]any) map[string]any {
	return map[string]any{"channel": args["channel"]}
}

// Canonicalize accepts {"channel": id} with a channel id, which is its own canonical form (as the channel target's
// canonicaliser), and adds the connection's workspace as team; a team argument must already be that workspace (so
// the canonical form canonicalises to itself). A channel name, a user id or a direct message is invalid_input, as is
// a connection whose workspace isn't known yet.
func (messageWatch) Canonicalize(ctx kit.Ctx, args map[string]any) (map[string]any, error) {
	for k := range args {
		if k != "channel" && k != "team" {
			return nil, invalidArg("unknown watch argument; the arguments are channel and team")
		}
	}
	ch, ok := args["channel"].(string)
	switch {
	case ok && strings.HasPrefix(ch, "D") && channelID.MatchString(ch):
		return nil, invalidArg("direct messages (D…) can't be watched: the connection doesn't ask for im:history")
	case !ok || !channelID.MatchString(ch):
		return nil, invalidArg("channel is a channel id (C… or G…); names and user ids are not resolved")
	}
	team := connectionTeam(ctx)
	if team == "" {
		return nil, errWorkspaceUnknown
	}
	if t, present := args["team"]; present && t != team {
		return nil, invalidArg("team is the connection's workspace and can't name another")
	}
	return map[string]any{"channel": ch, "team": team}, nil
}

// errWorkspaceUnknown refuses a watch before the connection's workspace is known: target_unresolved, as Mattermost's
// and GitLab's unknown account (the input is fine; the connection isn't ready).
var errWorkspaceUnknown = &kit.CallError{Code: problem.TargetUnresolved,
	Reason: "the connection's workspace is not known yet; try again once the connection is checked"}

// invalidArg is a refusal before anything is sent: the kit's invalid_input, whose fixed-text reason the caller sees
// (a *kit.Error is a service error, whose text the gateway never shows). The text never quotes the caller's input.
func invalidArg(msg string) error {
	return &kit.CallError{Code: problem.InvalidInput, Reason: kit.Scrub(msg, kit.MaxErrorMessage)}
}

// Normalize turns one page into message.created events, oldest first. It never calls the service.
func (messageWatch) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	return normalizeChannel(ctx, page, nil)
}

// normalizeChannel is a channel kind's Normalize: slack.message.created's with keep nil, slack.mention.created's
// with a filter on the messages (and app_mention events accepted from the stream).
func normalizeChannel(ctx kit.Ctx, page kit.RawPage, keep func(slackMessage) bool) ([]kit.Event, error) {
	if page.Status == 304 {
		return nil, nil
	}
	if page.Status != 0 && (page.Status < 200 || page.Status > 299) {
		return nil, ErrPage
	}
	want, _ := page.Args["channel"].(string)
	team, _ := page.Args["team"].(string)
	if !channelID.MatchString(want) || strings.HasPrefix(want, "D") || !teamID.MatchString(team) {
		return nil, ErrPage
	}
	if page.Streamed || looksStreamed(page.Body) {
		user, ok := streamUser(ctx, team)
		if !ok {
			return nil, ErrPage
		}
		return normalizeEnvelope(page.Body, want, team, user, keep)
	}
	var raw struct {
		OK       bool              `json:"ok"`
		Messages []json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(page.Body), &raw); err != nil || !raw.OK {
		return nil, ErrPage
	}
	events := make([]kit.Event, 0, len(raw.Messages))
	for _, r := range slices.Backward(raw.Messages) { // history is newest first
		var m slackMessage
		if json.Unmarshal(r, &m) != nil {
			events = append(events, kit.UnusableItem())
			continue
		}
		if keep != nil && !keep(m) {
			continue
		}
		if ev, ok := messageEvent(want, m); ok {
			events = append(events, ev)
		}
	}
	return events, nil
}

// looksStreamed reports whether a page unmarked as streamed is a socket-mode message: no "ok" (every Web API
// answer has it) and a "type" or an "envelope_id".
func looksStreamed(body []byte) bool {
	var probe struct {
		OK         json.RawMessage `json:"ok"`
		Type       json.RawMessage `json:"type"`
		EnvelopeID json.RawMessage `json:"envelope_id"`
	}
	if json.Unmarshal(bytes.TrimSpace(body), &probe) != nil {
		return false
	}
	return probe.OK == nil && (probe.Type != nil || probe.EnvelopeID != nil)
}

// authorization is one installation an event was delivered for.
type authorization struct {
	TeamID string `json:"team_id"`
	UserID string `json:"user_id"`
}

// authorizations reads payload.authorizations, an array in current payloads and a single object in some older
// examples; anything else is none.
func authorizations(raw json.RawMessage) []authorization {
	var list []authorization
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	var one authorization
	if json.Unmarshal(raw, &one) == nil {
		return []authorization{one}
	}
	return nil
}

// streamUser returns the user of the source's connection's account ("team:user", the auth.test probe's) when its
// team is the source's: the socket is shared by the Slack app's connections, so a streamed message is the source's
// only when Slack names that account for it. false (no context, or another workspace's account) refuses the page.
func streamUser(ctx kit.Ctx, team string) (string, bool) {
	if ctx == nil {
		return "", false
	}
	connTeam, user, ok := strings.Cut(ctx.Connection().Account, ":")
	if !ok || connTeam != team || !userID.MatchString(user) {
		return "", false
	}
	return user, true
}

// namedFor reports whether an envelope's authorizations name the installation of user in team.
func namedFor(auths json.RawMessage, team, user string) bool {
	return slices.ContainsFunc(authorizations(auths), func(a authorization) bool {
		return a.TeamID == team && a.UserID == user
	})
}

// channelTypes are the channel_type values of a message event in a channel or a private channel.
var channelTypes = []string{"channel", "group"}

// normalizeEnvelope handles one socket-mode envelope of the source's channel want in workspace team, for the
// connection's user there. An envelope whose authorizations don't name that installation (another workspace's, or
// another connection's on the app's shared socket), or one without a well-formed app id, is ErrForeignWorkspace; a
// message for another channel, or one not in a channel or private channel (channel_type), is skipped (the
// broker's stream match already dropped it; this is the second check).
//
// keep, when set (slack.mention.created), filters the messages, and an app_mention event (Slack sends it to a bot
// mentioned in a channel it is in; it has no channel_type) counts as the message it reports.
func normalizeEnvelope(body []byte, want, team, user string, keep func(slackMessage) bool) ([]kit.Event, error) {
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
	if !namedFor(p.Authorizations, team, user) || !appID.MatchString(p.APIAppID) {
		return nil, ErrForeignWorkspace
	}
	if len(env.Payload.Event) == 0 {
		return nil, nil
	}
	var ev struct {
		slackMessage
		Channel     string `json:"channel"`
		ChannelType string `json:"channel_type"`
	}
	err := json.Unmarshal(env.Payload.Event, &ev)
	if ev.Channel != want {
		return nil, nil
	}
	if err != nil {
		return []kit.Event{kit.UnusableItem()}, nil
	}
	switch {
	case ev.Type == "message" && slices.Contains(channelTypes, ev.ChannelType):
	case ev.Type == eventAppMention && keep != nil:
		ev.Type = "message" // the mention is the message: one event id whichever of the two arrives
	default:
		return nil, nil
	}
	if keep != nil && !keep(ev.slackMessage) {
		return nil, nil
	}
	if e, ok := messageEvent(ev.Channel, ev.slackMessage); ok {
		return []kit.Event{e}, nil
	}
	return nil, nil
}

// knownSubtypes are the message subtypes that are ordinary new messages; skipSubtypes are not creations.
var (
	knownSubtypes = []string{"", "bot_message", "thread_broadcast", "me_message", "file_share"}
	skipSubtypes  = []string{"message_changed", "message_deleted", "message_replied"}
)

// messageEvent turns one message of a channel into a message.created event; false skips it. The item is the
// message with its channel (ChannelMessage).
func messageEvent(channel string, m slackMessage) (kit.Event, bool) {
	if m.Hidden || slices.Contains(skipSubtypes, m.Subtype) || (m.Type != "" && m.Type != "message") {
		return kit.Event{}, false
	}
	at, ok := tsParse(m.TS)
	if !ok {
		return kit.UnusableItem(), true
	}
	item := projectMessage(m)
	if item.Subtype != "" && !subtypeRE.MatchString(item.Subtype) {
		item.Subtype = "unknown"
	}
	kit.Project(&item, kit.FieldsStandard)
	// The item carries its conversation: the read ops' field maps scope by channel (item-relative first), so a
	// data rule or lock scoped to a conversation applies to its events as to its call results.
	b, err := json.Marshal(ChannelMessage{Channel: channel, Message: item})
	if err != nil {
		return kit.UnusableItem(), true
	}
	ev := kit.Event{Type: "message.created", Version: m.TS, Time: at, Item: b,
		Subject: kit.Subject{Type: ItemMessage, ID: itemKey(channel, m.TS), Title: title(m.Text)}}
	switch {
	case m.User != "":
		ev.Actor = &kit.Actor{ID: m.User}
	case m.BotID != "":
		ev.Actor = &kit.Actor{ID: m.BotID}
	}
	if !slices.Contains(knownSubtypes, m.Subtype) {
		ev.Changes = []string{"subtype"}
	}
	return ev, true
}

// subtypeRE is what a message subtype looks like; another value is projected as "unknown".
var subtypeRE = codePattern

// tsParse reads a Slack ts ("1768469400.000100": Unix seconds and microseconds) as a UTC time. Only Slack's one
// spelling (messageTS: six fraction digits) is accepted, so an event's subject id is always usable as a ts target.
func tsParse(ts string) (time.Time, bool) {
	if !messageTS.MatchString(ts) {
		return time.Time{}, false
	}
	sec, frac, _ := strings.Cut(ts, ".")
	n, err := strconv.ParseInt(sec, 10, 64)
	if err != nil || n > 1<<40 {
		return time.Time{}, false
	}
	us, err := strconv.ParseInt(frac, 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.Unix(n, us*1000).UTC(), true
}

// itemKey is manifest.ItemKey (which the connector can't import): the scope value and the id joined with ":", each
// with "%" and ":" percent-encoded. A test keeps them equal.
func itemKey(scope, id string) string {
	esc := func(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "%", "%25"), ":", "%3A") }
	return esc(scope) + ":" + esc(id)
}

// maxTitle bounds an event title in runes.
const maxTitle = 80

// title is a message's first non-blank line, with control and format characters dropped and spaces collapsed,
// at most maxTitle runes: a single line that can't break an app's layout. It is service content, screened with
// the item.
func title(text string) string {
	for line := range strings.Lines(text) {
		var b strings.Builder
		n, space := 0, false
		for _, r := range line {
			switch {
			case unicode.IsSpace(r):
				space = b.Len() > 0
				continue
			case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar:
				continue
			}
			if n == maxTitle {
				return strings.TrimSpace(b.String()) + "…"
			}
			if space {
				b.WriteByte(' ')
				n++
				space = false
				if n == maxTitle {
					return strings.TrimSpace(b.String()) + "…"
				}
			}
			b.WriteRune(r)
			n++
		}
		if b.Len() > 0 {
			return b.String()
		}
	}
	return ""
}
