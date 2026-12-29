package mattermost

import (
	"cmp"
	"regexp"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// The common writes (09 Initial connectors): post, reply in thread, edit own post, react.

// MaxMessageRunes is the longest message Mattermost stores (its post message limit, in runes).
const MaxMessageRunes = 16383

// channelWide matches a mention that notifies every member of a channel. Mattermost matches mentions without
// regard to case, and a mention may end in periods ("@here."); this is wider on purpose (any "@all", "@channel" or
// "@here" not continued by a username character), since it only adds a risk note.
var channelWide = regexp.MustCompile(`(?i)@(channel|all|here)\.*([^a-z0-9._-]|$)`)

// messageNotes are the risk notes of a message to a channel.
func messageNotes(msg string) []string {
	notes := []string{"Visible to every member of the channel; Mattermost notifies the people it mentions."}
	if channelWide.MatchString(msg) {
		notes = append(notes, "The message mentions @channel, @all or @here: Mattermost notifies every member of the channel.")
	}
	return notes
}

// checkMessage refuses a message with nothing visible in it. Its text is fixed: the message is never quoted.
func checkMessage(msg string) error {
	if strings.TrimSpace(msg) == "" {
		return invalid("the message is empty")
	}
	return nil
}

// created checks a post the service says it created: an id, and the channel and thread the request named. A 2xx
// means the post may exist, and these ops are at_most_once, so anything else is an unknown outcome, never a
// transient error an agent would retry into a second post.
func created(p mmPost, channel, root string) (Post, error) {
	if !ValidID(p.ID) || p.ChannelID != channel || p.RootID != root {
		return Post{}, unknownOutcome
	}
	return projectPost(p), nil
}

// unknownOutcome is a create or reply whose 2xx answer isn't the post asked for.
var unknownOutcome = &kit.CallError{Code: problem.UnknownOutcome,
	Reason: "Mattermost did not confirm the message; read the channel before retrying"}

// sendPost sends a POST /posts (create or reply, both at_most_once) and decodes the created post. An answer that
// doesn't refuse it (a 5xx, a 2xx that isn't JSON) is unknown_outcome by the gateway's rule for at_most_once writes.
func sendPost(ctx kit.Ctx, body any, out *mmPost) error {
	return do(ctx, ctx.Request("POST", "/posts", kit.JSON(body)), out)
}

// --- mattermost.post.create ---

// PostCreateIn is a new post in a channel.
type PostCreateIn struct {
	ChannelRef
	Message string `json:"message" kelso:"summary_trim=60,free_text" doc:"The message (Markdown). @channel, @all and @here notify every member of the channel." jsonschema:"minLength=1,maxLength=16383"`
}

// PostCreate posts a message in a channel as the connection's account.
var PostCreate = kit.Op[PostCreateIn, Post]{
	ID: "mattermost.post.create", Version: 1, Title: "Post a message",
	Summary: `Post in Mattermost channel {channel_id}: "{message|trim:60}"`, Targets: channelTargets,
	Preview: func(_ kit.Ctx, in PostCreateIn) (kit.Preview, error) {
		if err := checkMessage(in.Message); err != nil {
			return kit.Preview{}, err
		}
		return kit.Preview{Text: "Post in channel " + in.ChannelID, After: in.Message, RiskNotes: messageNotes(in.Message)}, nil
	},
	Run: func(ctx kit.Ctx, in PostCreateIn) (Post, error) {
		if err := checkMessage(in.Message); err != nil {
			return Post{}, err
		}
		var p mmPost
		body := map[string]string{"channel_id": in.ChannelID, "message": in.Message}
		if err := sendPost(ctx, body, &p); err != nil {
			return Post{}, err
		}
		return created(p, in.ChannelID, "")
	},
}

// --- mattermost.post.reply ---

// PostReplyIn is a reply in a thread.
type PostReplyIn struct {
	ChannelRef
	RootID  string `json:"root_id" kelso:"summary,target" doc:"The thread's root post (the post that started the thread, not a reply), in channel_id." jsonschema:"pattern=^[a-z0-9]{26}$"`
	Message string `json:"message" kelso:"summary_trim=60,free_text" doc:"The reply (Markdown). @channel, @all and @here notify every member of the channel." jsonschema:"minLength=1,maxLength=16383"`
}

// PostReply replies in a thread as the connection's account. Mattermost refuses a root post of another channel and a
// root that is itself a reply.
var PostReply = kit.Op[PostReplyIn, Post]{
	ID: "mattermost.post.reply", Version: 1, Title: "Reply in a thread",
	Summary: `Reply to post {root_id} in Mattermost channel {channel_id}: "{message|trim:60}"`, Targets: replyTargets,
	Preview: func(_ kit.Ctx, in PostReplyIn) (kit.Preview, error) {
		if err := checkMessage(in.Message); err != nil {
			return kit.Preview{}, err
		}
		notes := append(messageNotes(in.Message), "Mattermost also notifies the thread's followers.")
		return kit.Preview{Text: "Reply in the thread of post " + in.RootID + " in channel " + in.ChannelID,
			After: in.Message, RiskNotes: notes}, nil
	},
	Run: func(ctx kit.Ctx, in PostReplyIn) (Post, error) {
		if err := checkMessage(in.Message); err != nil {
			return Post{}, err
		}
		var p mmPost
		body := map[string]string{"channel_id": in.ChannelID, "root_id": in.RootID, "message": in.Message}
		if err := sendPost(ctx, body, &p); err != nil {
			return Post{}, err
		}
		return created(p, in.ChannelID, in.RootID)
	},
}

// --- mattermost.post.update ---

// PostUpdateIn edits the connection account's own post. message is tagged target so the approval binds it (the
// manifest's bind): an approval to edit a post to one text can't be spent on another text.
type PostUpdateIn struct {
	PostRef
	Message string `json:"message" kelso:"summary_trim=60,free_text,target" doc:"The post's new message (Markdown); it replaces the whole message." jsonschema:"minLength=1,maxLength=16383"`
}

// readPost reads a post of the named channel with a declared read of mattermost.post.get (09 Declared reads), whose
// own check refuses a deleted post or one of another channel (not_found); the answer is checked again here. The read
// is never the write's own request: an approved write's only request of its own is the write (06 Approval
// statement, "Declared reads are not the approved request"), so the lookup can't use the approval's grant (before
// 1.3.0 it did, and the approved write was refused approval_closed).
func readPost(ctx kit.Ctx, ref PostRef) (Post, error) {
	var p Post
	if err := kit.ReadOp(ctx, PostGet.ID, PostGetIn{PostRef: ref, View: kit.View{Fields: kit.FieldsMinimal}}, &p); err != nil {
		return Post{}, err
	}
	if p.ID != ref.PostID || p.ChannelID != ref.ChannelID {
		return Post{}, notFound("no such post in this channel")
	}
	return p, nil
}

// errAccountUnknown refuses an op that needs the connection's account before it is known: target_unresolved, as
// GitLab's (the input is fine; the connection isn't ready).
var errAccountUnknown = &kit.CallError{Code: problem.TargetUnresolved,
	Reason: "the connection's Mattermost account is not known yet; try again once the connection is checked"}

// account returns the connection's pinned account (the Mattermost user id), or refuses: without it the op can't
// tell the account's own posts from others'.
func account(ctx kit.Ctx) (string, error) {
	a := ctx.Connection().Account
	if !ValidID(a) {
		return "", errAccountUnknown
	}
	return a, nil
}

// PostUpdate edits a post of the connection's own account. It reads the post first and refuses, before writing, a
// post of another channel (not_found) or of another author (source_forbidden): a system or team admin's token may
// edit anyone's post, which this op must not do.
var PostUpdate = kit.Op[PostUpdateIn, Post]{
	ID: "mattermost.post.update", Version: 1, Title: "Edit my post",
	Summary: `Edit own post {post_id} in Mattermost channel {channel_id}: "{message|trim:60}"`, Targets: postTargets,
	// Preview doesn't read the post, so the current text is not shown. Run reads it and refuses another author's.
	Preview: func(_ kit.Ctx, in PostUpdateIn) (kit.Preview, error) {
		if err := checkMessage(in.Message); err != nil {
			return kit.Preview{}, err
		}
		notes := append(messageNotes(in.Message),
			"The post's current text is not shown: it can't be read before the decision yet. Read it with mattermost.post.get to compare.",
			"Only a post of the connection's own account is edited; another author's post is refused.")
		return kit.Preview{Text: "Edit own post " + in.PostID + " in channel " + in.ChannelID + " (current text not shown)",
			After: in.Message, RiskNotes: notes}, nil
	},
	Run: func(ctx kit.Ctx, in PostUpdateIn) (Post, error) {
		if err := checkMessage(in.Message); err != nil {
			return Post{}, err
		}
		me, err := account(ctx)
		if err != nil {
			return Post{}, err
		}
		cur, err := readPost(ctx, in.PostRef)
		if err != nil {
			return Post{}, err
		}
		if cur.UserID != me || cur.Type != "" {
			return Post{}, &kit.Error{Class: kit.ErrSourceForbidden, Status: 403,
				Message: "the post is not the connection account's own message; only its own posts are edited"}
		}
		var p mmPost
		req := ctx.Request("PUT", "/posts/{post_id}/patch", kit.Path(in.PostID), kit.JSON(map[string]string{"message": in.Message}))
		if err := do(ctx, req, &p); err != nil {
			return Post{}, err
		}
		if p.ID != in.PostID || p.ChannelID != in.ChannelID {
			return Post{}, &kit.CallError{Code: problem.UnknownOutcome, Reason: "Mattermost did not confirm the edit"}
		}
		return projectPost(p), nil
	},
}

// --- mattermost.post.react ---

// PostReactIn adds a reaction to a post. emoji_name is tagged target so the approval binds it with the post and
// channel.
type PostReactIn struct {
	PostRef
	EmojiName string `json:"emoji_name" kelso:"summary,target" doc:"The emoji's name without colons: thumbsup, +1, white_check_mark, or a custom emoji's name." jsonschema:"minLength=1,maxLength=64,pattern=^[a-z0-9_+-]+$"`
}

// Reaction is a reaction as the account added it.
type Reaction struct {
	UserID    string `json:"user_id"`
	PostID    string `json:"post_id"`
	EmojiName string `json:"emoji_name"`
	CreatedAt string `json:"created_at,omitempty"`
}

type mmReaction struct {
	UserID    string `json:"user_id"`
	PostID    string `json:"post_id"`
	EmojiName string `json:"emoji_name"`
	CreateAt  int64  `json:"create_at"`
	UpdateAt  int64  `json:"update_at"` // when it was added again or removed
	ChannelID string `json:"channel_id"`
}

// at is when the reaction was last added or removed.
func (r mmReaction) at() int64 { return cmp.Or(r.UpdateAt, r.CreateAt) }

// PostReact adds a reaction to a post of the named channel as the connection's account. It reads the post first and
// refuses one of another channel (not_found). Mattermost keeps one reaction per user, post and emoji: adding it
// again answers the same reaction.
var PostReact = kit.Op[PostReactIn, Reaction]{
	ID: "mattermost.post.react", Version: 1, Title: "React to a post",
	Summary: "React with :{emoji_name}: to post {post_id} in Mattermost channel {channel_id}", Targets: postTargets,
	Preview: func(_ kit.Ctx, in PostReactIn) (kit.Preview, error) {
		return kit.Preview{Text: "React with :" + in.EmojiName + ": to post " + in.PostID + " in channel " + in.ChannelID,
			RiskNotes: []string{"Visible to every member of the channel; the post's author may be notified."}}, nil
	},
	Run: func(ctx kit.Ctx, in PostReactIn) (Reaction, error) {
		me, err := account(ctx)
		if err != nil {
			return Reaction{}, err
		}
		if _, err := readPost(ctx, in.PostRef); err != nil {
			return Reaction{}, err
		}
		var r mmReaction
		body := map[string]string{"user_id": me, "post_id": in.PostID, "emoji_name": in.EmojiName}
		if err := do(ctx, ctx.Request("POST", "/reactions", kit.JSON(body)), &r); err != nil {
			return Reaction{}, err
		}
		if r.PostID != in.PostID || r.UserID != me || r.EmojiName != in.EmojiName {
			return Reaction{}, &kit.CallError{Code: problem.UnknownOutcome, Reason: "Mattermost did not confirm the reaction"}
		}
		return Reaction{UserID: r.UserID, PostID: r.PostID, EmojiName: r.EmojiName, CreatedAt: millis(r.CreateAt)}, nil
	},
}
