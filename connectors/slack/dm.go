package slack

import (
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Direct messages to a user (09 Direct messages to a user). A post names a conversation, never a
// user: chat.postMessage with a user id as its channel may land in the user's conversation with Slackbot or in the
// app's home rather than in the account's direct conversation with them. So a direct message reads the conversation
// first (slack.dm.get, a declared read: it is never the write's own request, and an approved write's only request is
// the post) and posts there. The plan the gateway builds while the write is held runs the same read, so the request
// an approver signs (rh) names the conversation.
//
// A user the account has no direct conversation with yet has none to find: slack.dm.open opens one (a write of its
// own that sends the user nothing), and slack.dm.message.post refuses with not_found until then. Opening and posting
// can't be one approved write, since an approval grants the write one request.

// UserRef names a user by id.
type UserRef struct {
	User string `json:"user" kelso:"summary,target" doc:"The user's id: U… (or W… in an organisation-wide workspace), as slack.user.list and messages name them" jsonschema:"pattern=^[UW][A-Z0-9]+$,minLength=7,maxLength=24"`
}

// DM is a direct conversation with a user. Channel is empty when the account has none with the user (slack.dm.get):
// "none yet" is an answer, not a failed read, so a direct message's preview and plan can refuse with not_found
// themselves (a failed declared read would be the gateway's fixed upstream_error).
type DM struct {
	Channel string `json:"channel,omitempty"`
	User    string `json:"user"`
}

// canonicalUser is the user target's canonicaliser: a user id has one spelling.
func canonicalUser(_ kit.Ctx, v string) (string, error) {
	if !userID.MatchString(v) {
		return "", errNotUser
	}
	return v, nil
}

const errNotUser = constError("slack: not a user id")

var userTargets = kit.Targets{"user": canonicalUser}

// opened is conversations.open's answer (return_im false: the conversation's id only).
type opened struct {
	envelope
	Channel struct {
		ID string `json:"id"`
	} `json:"channel"`
}

// noDM is the refusal of a user the account has no direct conversation with.
var noDM = &kit.CallError{Code: problem.NotFound,
	Reason: "no direct conversation with this user yet: open one with slack.dm.open, then post again"}

// dmID returns the conversation id of a conversations.open answer, or noDM: a direct conversation's id is D….
func dmID(o opened) (string, error) {
	if !channelID.MatchString(o.Channel.ID) || o.Channel.ID[0] != 'D' {
		return "", noDM
	}
	return o.Channel.ID, nil
}

// --- slack.dm.get ---

// dmGetListed is how many conversations slack.dm.get asks conversations.list for at a time: Slack's most.
const dmGetListed = 1000

// DMGet finds the direct conversation with a user without creating one: the account's IMs (conversations.list,
// types im, im:read), page by page until one is with the user. A user the account has no conversation with (or an
// unknown user) answers an empty channel. It never sends conversations.open: that route is slack.dm.open's, a
// write, so a read grant can't open a conversation whatever its body says.
var DMGet = kit.Op[UserRef, DM]{
	ID: "slack.dm.get", Version: 1, Title: "Find a direct conversation",
	Summary: "Find the Slack direct conversation with user {user}",
	Targets: userTargets,
	Run: func(ctx kit.Ctx, in UserRef) (DM, error) {
		cursor := ""
		for {
			var raw struct {
				envelope
				Channels []struct {
					ID   string `json:"id"`
					User string `json:"user"`
				} `json:"channels"`
			}
			req := ctx.Request("GET", "/conversations.list", kit.Query("types", "im"),
				kit.Query("limit", dmGetListed), kit.QueryIf("cursor", cursor))
			if err := call(ctx, req, &raw); err != nil {
				return DM{}, err
			}
			for _, c := range raw.Channels {
				if c.User == in.User && channelID.MatchString(c.ID) && c.ID[0] == 'D' {
					return DM{Channel: c.ID, User: in.User}, nil
				}
			}
			if cursor = raw.Metadata.NextCursor; cursor == "" {
				return DM{User: in.User}, nil
			}
		}
	},
}

// findDM reads the direct conversation with user through the declared read of slack.dm.get. The answer's user is
// not compared: the read ran on this input, and a preview's read is screened by the connection's data rules, which
// may mask a user id (pii).
func findDM(ctx kit.Ctx, user string) (string, error) {
	var dm DM
	if err := kit.ReadOp(ctx, DMGet.ID, UserRef{User: user}, &dm); err != nil {
		return "", err
	}
	if !channelID.MatchString(dm.Channel) || dm.Channel[0] != 'D' {
		return "", noDM
	}
	return dm.Channel, nil
}

// --- slack.dm.open ---

// DMOpen opens (or resumes) the direct conversation with a user and returns it. Nothing reaches the user.
var DMOpen = kit.Op[UserRef, DM]{
	ID: "slack.dm.open", Version: 1, Title: "Open a direct conversation",
	Summary: "Open a Slack direct conversation with user {user}",
	Targets: userTargets,
	Preview: func(_ kit.Ctx, in UserRef) (kit.Preview, error) {
		return kit.Preview{Text: "Open a direct conversation with Slack user " + in.User,
			RiskNotes: []string{"Nothing is sent to the user: the conversation opens for this connection's account, and Slack may show it in the account's sidebar."}}, nil
	},
	Run: func(ctx kit.Ctx, in UserRef) (DM, error) {
		var o opened
		body := map[string]any{"users": in.User, "return_im": false}
		if err := call(ctx, ctx.Request("POST", "/conversations.open", kit.JSON(body)), &o); err != nil {
			return DM{}, err
		}
		ch, err := dmID(o)
		if err != nil {
			return DM{}, &kit.CallError{Code: problem.UnknownOutcome, Reason: "Slack did not name the conversation it opened"}
		}
		return DM{Channel: ch, User: in.User}, nil
	},
}

// --- slack.dm.message.post ---

// DMPostIn is a direct message to a user.
type DMPostIn struct {
	UserRef
	Text   string `json:"text" kelso:"summary_trim=60,free_text" doc:"Message text (Slack mrkdwn; <@U…> mentions a user)" jsonschema:"minLength=1,maxLength=40000,pattern=\\S"`
	Thread string `json:"thread_ts,omitempty" kelso:"summary" doc:"Reply in the thread of this message (its ts) in the conversation" jsonschema:"pattern=^[0-9]+[.][0-9]+$,maxLength=24"`
}

// DMPosted is what a direct message returns: the post, and the user it was for.
type DMPosted struct {
	Posted
	User string `json:"user"`
}

// previewDM names the user and the conversation the read found, so the approver sees where the message goes.
func previewDM(ctx kit.Ctx, in DMPostIn) (kit.Preview, error) {
	ch, err := findDM(ctx, in.User)
	if err != nil {
		return kit.Preview{}, err
	}
	p := kit.Preview{After: in.Text, Text: "Send a direct message to Slack user " + in.User + " (conversation " + ch + ")"}
	if in.Thread != "" {
		p.Text += ", as a reply in the thread of message " + in.Thread
	}
	p.RiskNotes = append([]string{"Slack notifies the user; only the two of you can read it."}, textNotes(in.Text)...)
	return p, nil
}

// DMMessagePost posts a direct message to a user in the account's direct conversation with them. As for
// slack.message.post, unfurling is off, parse is none and link_names false, and a failure after which Slack may have
// posted is unknown_outcome.
var DMMessagePost = kit.Op[DMPostIn, DMPosted]{
	ID: "slack.dm.message.post", Version: 1, Title: "Send a direct message",
	Summary: `Send a Slack direct message to user {user}: "{text|trim:60}"`,
	Targets: userTargets,
	Preview: previewDM,
	Run: func(ctx kit.Ctx, in DMPostIn) (DMPosted, error) {
		ch, err := findDM(ctx, in.User)
		if err != nil {
			return DMPosted{}, err
		}
		body := map[string]any{"channel": ch, "text": in.Text, "unfurl_links": false, "unfurl_media": false,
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
			return DMPosted{}, err
		}
		if raw.Channel != ch {
			return DMPosted{}, unknownOutcome
		}
		return DMPosted{Posted: Posted{Channel: raw.Channel, TS: raw.TS, ThreadTS: raw.Message.ThreadTS}, User: in.User}, nil
	},
}
