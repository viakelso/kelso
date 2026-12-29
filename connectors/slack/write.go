package slack

import (
	"regexp"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// messageTS is the one spelling of a message's ts Slack hands out: Unix seconds and six fraction digits. Another
// spelling of the same number ("1768469400.0001") would be a second policy target for one ts, so the ts target
// accepts only this one (target_unresolved otherwise), and the input schema already refuses the others.
//
// A ts is unique only within its channel: the same ts in two channels is two messages. The ts target is therefore
// never a message on its own; an op that has one also has the channel target, and a policy rule that means one
// message names both (channel C… and ts …). A rule on the ts alone matches that ts in every conversation.
var messageTS = regexp.MustCompile(`^[1-9][0-9]{0,11}[.][0-9]{6}$`)

func canonicalTS(_ kit.Ctx, v string) (string, error) {
	if !messageTS.MatchString(v) {
		return "", errNotTS
	}
	return v, nil
}

const errNotTS = constError("slack: not a message ts")

// The common writes beyond slack.message.post: edit own message and react. Reply in thread is
// slack.message.post with thread_ts. Both send exactly one request (wire single) and quote only validated ids in
// their previews' text, so a preview line can't be forged by message content. A retried edit is harmless (the
// same text again); a retried reaction is already_reacted (conflict), never a second reaction.

// --- slack.message.update ---

// MessageUpdateIn replaces the text of a message the credential posted.
type MessageUpdateIn struct {
	Channel string `json:"channel" kelso:"summary,target" doc:"Conversation id of the message: C… or G… (channel, public or private) or D… (direct message)" jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
	TS      string `json:"ts" kelso:"summary,target" doc:"The message to edit (its ts); only a message this connection's account posted can be edited" jsonschema:"pattern=^[1-9][0-9]*[.][0-9]{6}$,minLength=8,maxLength=19"`
	Text    string `json:"text" kelso:"summary_trim=60,free_text" doc:"The message's new text (Slack mrkdwn; <@U…> mentions a user)" jsonschema:"minLength=1,maxLength=40000,pattern=\\S"`
}

// Updated is what an edit returns.
type Updated struct {
	Channel string `json:"channel"`
	TS      string `json:"ts"`
}

// previewUpdate shows the new text, and names the message by its channel and ts only. The current text (Before)
// is not shown: the gateway runs Preview without a way to send (no lookups before the decision), so it can't read
// the message. The Describe-time reads (09 Declared reads) are to provide a read-only call of a
// declared read route before the decision; with it, Before is the message's text read through
// conversations.history (channel, latest = ts, inclusive, limit 1; conversations.replies for a thread reply), shown
// screened like any read, and a message that isn't there or isn't the account's own refuses the edit early.
func previewUpdate(_ kit.Ctx, in MessageUpdateIn) (kit.Preview, error) {
	p := kit.Preview{After: in.Text, Text: "Edit message " + in.TS + " in " + where(in.Channel) + " (current text not shown)"}
	p.RiskNotes = []string{
		"The message's current text is not shown: it can't be read before the decision yet. Read it with slack.message.list (this channel; the ts is the message) to compare.",
		"Replaces the message's text for every member of the conversation; Slack marks it as edited and notifies people the new text mentions.",
	}
	p.RiskNotes = append(p.RiskNotes, textNotes(in.Text)...)
	if strings.Contains(in.Text, "://") {
		// chat.update has no unfurl switch, unlike chat.postMessage.
		p.RiskNotes = append(p.RiskNotes, "Contains a link: Slack may fetch it to show a preview.")
	}
	return p, nil
}

// MessageUpdate edits a message the credential posted (chat.update). Slack refuses another author's message
// (cant_update_message, source_forbidden). parse is none and link_names false, as for a post.
var MessageUpdate = kit.Op[MessageUpdateIn, Updated]{
	ID: "slack.message.update", Version: 1, Title: "Edit own message",
	Summary: `Edit message {ts} in Slack channel {channel}: "{text|trim:60}"`,
	Targets: kit.Targets{"channel": canonicalChannel, "ts": canonicalTS},
	Preview: previewUpdate,
	Run: func(ctx kit.Ctx, in MessageUpdateIn) (Updated, error) {
		body := map[string]any{"channel": in.Channel, "ts": in.TS, "text": in.Text, "parse": "none", "link_names": false}
		var raw struct {
			envelope
			Channel string `json:"channel"`
			TS      string `json:"ts"`
		}
		if err := call(ctx, ctx.Request("POST", "/chat.update", kit.JSON(body)), &raw); err != nil {
			return Updated{}, err
		}
		return Updated{Channel: raw.Channel, TS: raw.TS}, nil
	},
}

// --- slack.reaction.add ---

// ReactionAddIn adds a reaction to a message.
type ReactionAddIn struct {
	Channel   string `json:"channel" kelso:"summary,target" doc:"Conversation id of the message: C… or G… (channel, public or private) or D… (direct message)" jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
	Timestamp string `json:"timestamp,omitempty" kelso:"summary,target" doc:"The message to react to (its ts). Send this or ts, not both" jsonschema:"pattern=^[1-9][0-9]*[.][0-9]{6}$,minLength=8,maxLength=19"`
	// TS (1.8.0) is another name for timestamp, the one slack.message.update and the watch kinds' subject.args use:
	// the kit folds it into Timestamp before the call is described, held, hashed or recorded (alias_of).
	TS   string `json:"ts,omitempty" kelso:"alias_of=timestamp" doc:"Another name for timestamp (the message's ts), as the slack events' subject.args name it. Send this or timestamp, not both" jsonschema:"pattern=^[1-9][0-9]*[.][0-9]{6}$,minLength=8,maxLength=19"`
	Name string `json:"name" kelso:"summary" doc:"Emoji name without colons (thumbsup, white_check_mark, or a custom emoji), optionally with a skin tone (thumbsup::skin-tone-2)" jsonschema:"pattern=^[a-z0-9_+'-]+(::skin-tone-[2-6])?$,minLength=1,maxLength=100"`
}

// Reacted is what a reaction returns.
type Reacted struct {
	Channel   string `json:"channel"`
	Timestamp string `json:"timestamp"`
	Reaction  string `json:"reaction"`
}

func previewReaction(_ kit.Ctx, in ReactionAddIn) (kit.Preview, error) {
	return kit.Preview{After: ":" + in.Name + ":",
		Text:      "React with :" + in.Name + ": to message " + in.Timestamp + " in " + where(in.Channel),
		RiskNotes: []string{"Every member of the conversation sees the reaction, and Slack may notify the message's author."}}, nil
}

// ReactionAdd adds an emoji reaction to a message (reactions.add). The same reaction twice is already_reacted
// (conflict).
var ReactionAdd = kit.Op[ReactionAddIn, Reacted]{
	ID: "slack.reaction.add", Version: 1, Title: "React to a message",
	Summary: `React :{name}: to message {timestamp} in Slack channel {channel}`,
	Targets: kit.Targets{"channel": canonicalChannel, "timestamp": canonicalTS},
	Preview: previewReaction,
	Run: func(ctx kit.Ctx, in ReactionAddIn) (Reacted, error) {
		body := map[string]any{"channel": in.Channel, "timestamp": in.Timestamp, "name": in.Name}
		var raw envelope
		if err := call(ctx, ctx.Request("POST", "/reactions.add", kit.JSON(body)), &raw); err != nil {
			return Reacted{}, err
		}
		return Reacted{Channel: in.Channel, Timestamp: in.Timestamp, Reaction: in.Name}, nil
	},
}
