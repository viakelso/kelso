package slack

import (
	"regexp"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// slackMessage is a message object as the Web API returns it.
type slackMessage struct {
	Type       string             `json:"type"`
	Subtype    string             `json:"subtype"`
	User       string             `json:"user"`
	BotID      string             `json:"bot_id"`
	Text       string             `json:"text"`
	TS         string             `json:"ts"`
	ThreadTS   string             `json:"thread_ts"`
	ReplyCount int                `json:"reply_count"`
	Hidden     bool               `json:"hidden"` // a message not shown in the channel (some system subtypes)
	Files      []slackMessageFile `json:"files"`  // project_files.go
	// Blocks and Attachments are read for their links only (links.go).
	Blocks      []slackBlock      `json:"blocks"`
	Attachments []slackAttachment `json:"attachments"`
	Edited      *struct {
		User string `json:"user"`
		TS   string `json:"ts"`
	} `json:"edited"`
}

// Message is the projection of a message. Text is Slack's mrkdwn as sent, untrusted content by its author (user).
type Message struct {
	TS         string        `json:"ts"`
	User       string        `json:"user,omitempty"`
	BotID      string        `json:"bot_id,omitempty"`
	Text       string        `json:"text"`
	Time       string        `json:"time,omitempty" kelso:"view=standard"`
	ThreadTS   string        `json:"thread_ts,omitempty" kelso:"view=standard"`
	ReplyCount int           `json:"reply_count,omitempty" kelso:"view=standard"`
	Subtype    string        `json:"subtype,omitempty" kelso:"view=standard"`
	Edited     string        `json:"edited,omitempty" kelso:"view=full"`
	Files      []MessageFile `json:"files,omitempty" kelso:"view=standard"` // project_files.go
	// Links are the URLs of the message's rich text link elements and of the links its attachments unfurl (links.go),
	// which its text may not hold: the author's text, as Text is. AttachmentLinks are its attachments' title_link
	// URLs, which the linked site or an app chose, not the author.
	Links           []string `json:"links,omitempty"`
	AttachmentLinks []string `json:"attachment_links,omitempty"`
	// Truncated: files hidden past the plan's history or without a Slack file id.
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

func projectMessage(m slackMessage) Message {
	out := Message{TS: m.TS, User: m.User, BotID: m.BotID, Text: m.Text, Time: tsTime(m.TS), ThreadTS: m.ThreadTS,
		ReplyCount: m.ReplyCount, Subtype: m.Subtype}
	if m.Edited != nil {
		out.Edited = m.Edited.TS
	}
	out.Links, out.AttachmentLinks = messageLinks(m)
	return out
}

// --- slack.message.list ---

// MessageListIn reads a channel's history or one thread.
type MessageListIn struct {
	kit.PageInput
	Channel string `json:"channel" kelso:"summary,target" doc:"Conversation id: C… or G… (channel, public or private) or D… (direct message)" jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
	Thread  string `json:"thread_ts,omitempty" kelso:"summary" doc:"Read this thread (the parent message's ts) instead of the channel history" jsonschema:"pattern=^[0-9]+[.][0-9]+$,maxLength=24"`
	Oldest  string `json:"oldest,omitempty" kelso:"summary" doc:"Only messages after this ts" jsonschema:"pattern=^[0-9]+[.][0-9]+$,maxLength=24"`
	Latest  string `json:"latest,omitempty" kelso:"summary" doc:"Only messages before this ts" jsonschema:"pattern=^[0-9]+[.][0-9]+$,maxLength=24"`
	kit.View
}

// MessagePage is a page of messages of one channel. Channel names the conversation for the content pipeline's
// scope (the manifest's field map: scope channel).
type MessagePage struct {
	Channel string    `json:"channel"`
	Items   []Message `json:"items"`
	Next    string    `json:"next,omitempty"`
	kit.PageState
}

// MessageList reads a channel's history, newest first, or a thread's replies, parent first.
var MessageList = kit.Op[MessageListIn, MessagePage]{
	ID: "slack.message.list", Version: 1, Title: "List messages of a channel or thread",
	Summary: "Read messages in Slack channel {channel}",
	Targets: channelTargets,
	Run: func(ctx kit.Ctx, in MessageListIn) (MessagePage, error) {
		path := "/conversations.history"
		oldest := historyOldest(in.Oldest)
		if in.Thread != "" {
			path = "/conversations.replies"
			oldest = in.Oldest
		}
		var raw struct {
			envelope
			Messages []slackMessage `json:"messages"`
		}
		req := ctx.Request("GET", path, kit.Query("channel", in.Channel), kit.QueryIf("ts", in.Thread),
			kit.QueryIf("oldest", oldest), kit.QueryIf("latest", in.Latest),
			kit.Query("limit", kit.Limit(in.Limit, 50, 200)), kit.QueryIf("cursor", in.Cursor))
		if err := call(ctx, req, &raw); err != nil {
			return MessagePage{}, err
		}
		page := MessagePage{Channel: in.Channel, Items: make([]Message, 0, len(raw.Messages)), Complete: true}
		for _, m := range raw.Messages {
			page.Items = append(page.Items, projectMessage(m))
			msg := &page.Items[len(page.Items)-1]
			msg.Files = projectFiles(in.Channel, m.Files, &msg.Truncated) // project_files.go
		}
		if next := raw.Metadata.NextCursor; next != "" {
			page.Next, page.Complete = next, false
		}
		return page, nil
	},
}

// --- slack.message.post ---

// MessagePostIn is a new message.
type MessagePostIn struct {
	Channel string `json:"channel" kelso:"summary,target" doc:"Conversation id to post in: C… or G… (channel, public or private) or D… (direct message)" jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
	Text    string `json:"text" kelso:"summary_trim=60,free_text" doc:"Message text (Slack mrkdwn; <@U…> mentions a user)" jsonschema:"minLength=1,maxLength=40000,pattern=\\S"`
	Thread  string `json:"thread_ts,omitempty" kelso:"summary" doc:"Reply in the thread of this message (its ts)" jsonschema:"pattern=^[0-9]+[.][0-9]+$,maxLength=24"`
}

// Posted is what a post returns.
type Posted struct {
	Channel  string `json:"channel"`
	TS       string `json:"ts"`
	ThreadTS string `json:"thread_ts,omitempty"`
}

// massMentions notify every member of a channel (or everyone online) rather than named people.
var massMentions = []string{"<!channel", "<!here", "<!everyone"}

// where names the conversation kind an id denotes: D… is a direct message; C… and G… are channels (public or
// private; G… is also a group DM). The preview can't look the name up: the op's only route is the post.
func where(channel string) string {
	if strings.HasPrefix(channel, "D") {
		return "Slack direct message " + channel
	}
	return "Slack channel " + channel
}

func previewPost(_ kit.Ctx, in MessagePostIn) (kit.Preview, error) {
	p := kit.Preview{After: in.Text, Text: "Post in " + where(in.Channel)}
	if in.Thread != "" {
		p.Text += ", as a reply in the thread of message " + in.Thread
	}
	p.RiskNotes = append([]string{"Every member of the conversation can read it, and Slack notifies those it mentions."},
		textNotes(in.Text)...)
	return p, nil
}

// textNotes are the risk notes a message text earns: mentions that notify more than named people, and links
// shown under a label.
func textNotes(text string) []string {
	var notes []string
	for _, m := range massMentions {
		if strings.Contains(text, m) {
			notes = append(notes, "Mentions @channel, @here or @everyone: notifies the whole channel.")
			break
		}
	}
	if strings.Contains(text, "<!subteam^") {
		notes = append(notes, "Mentions a user group: notifies all its members.")
	}
	if maskedLink.MatchString(text) {
		notes = append(notes, "Contains links shown under a label: readers see the label, not the address.")
	}
	if labelledRef.MatchString(text) {
		notes = append(notes, "Contains a channel reference or date shown under a label: readers see the label, not what it points to.")
	}
	return notes
}

// maskedLink is Slack's labelled link, <https://host/path|label>.
var maskedLink = regexp.MustCompile(`<[a-zA-Z][a-zA-Z0-9+.-]*:[^|>]*\|[^>]*>`)

// labelledRef is a channel reference or a date with a label of the sender's choosing: <#C…|label>,
// <!date^1768469400^{date}|fallback>.
var labelledRef = regexp.MustCompile(`<(#[CG][A-Z0-9]+|!date\^[^|>]*)\|[^>]*>`)

// unknownOutcome is a post Slack says it made, but not where it was sent: the caller must check the conversation
// rather than retry. A post that failed without a refusal is unknown_outcome by the gateway's rule for at_most_once
// writes.
var unknownOutcome = &kit.CallError{Code: problem.UnknownOutcome,
	Reason: "Slack may have posted the message elsewhere; check the conversation before retrying"}

// MessagePost posts a message, or a reply in a thread. Link and media unfurling are off (an unfurl makes Slack
// fetch the linked URLs), parse is none and link_names false, so only the explicit <!…> and <@…> forms mention
// anyone, and those are what the preview's risk notes look for.
var MessagePost = kit.Op[MessagePostIn, Posted]{
	ID: "slack.message.post", Version: 1, Title: "Post a message",
	Summary: `Post to Slack channel {channel}: "{text|trim:60}"`,
	Targets: channelTargets,
	Preview: previewPost,
	Run: func(ctx kit.Ctx, in MessagePostIn) (Posted, error) {
		body := map[string]any{"channel": in.Channel, "text": in.Text, "unfurl_links": false, "unfurl_media": false,
			"parse": "none", "link_names": false}
		if in.Thread != "" {
			body["thread_ts"] = in.Thread
		}
		var raw struct {
			envelope
			Channel string       `json:"channel"`
			TS      string       `json:"ts"`
			Message slackMessage `json:"message"`
		}
		if err := call(ctx, ctx.Request("POST", "/chat.postMessage", kit.JSON(body)), &raw); err != nil {
			return Posted{}, err
		}
		return Posted{Channel: raw.Channel, TS: raw.TS, ThreadTS: raw.Message.ThreadTS}, nil
	},
}

// Slack rejects fractional zero for history, so a zero start means omitting oldest.
func historyOldest(ts string) string {
	if strings.Trim(ts, "0.") == "" {
		return ""
	}
	return ts
}
