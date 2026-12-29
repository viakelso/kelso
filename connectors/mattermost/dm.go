package mattermost

import (
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Direct messages to a user (09 Direct messages to a user). A post names a channel, never a user,
// so a direct message reads the direct channel first (mattermost.dm.get, a declared read: never the write's own
// request, as an approved write's only request is the post) and posts there. The plan the gateway builds while the
// write is held runs the same read, so the request an approver signs (rh) names the channel.
//
// A user the account has no direct channel with has none to find: mattermost.dm.open opens one (a write of its own
// that sends the user nothing), and mattermost.dm.post.create refuses with not_found until then. Opening and posting
// can't be one approved write, since an approval grants the write one request.

// UserRef names a user by id.
type UserRef struct {
	UserID string `json:"user_id" kelso:"summary,target" doc:"The user's 26-character id, as posts and channel members name them" jsonschema:"pattern=^[a-z0-9]{26}$"`
}

// DM is the direct channel between the connection's account and a user. ChannelID is empty when the account has
// none with the user (mattermost.dm.get): "none yet" is an answer, not a failed read, so a direct message's preview
// and plan can refuse with not_found themselves (a failed declared read would be the gateway's fixed
// upstream_error).
type DM struct {
	ChannelID string `json:"channel_id,omitempty"`
	UserID    string `json:"user_id"`
}

var userTargets = kit.Targets{"user_id": CanonicalID}

// noDM is the refusal of a user the account has no direct channel with.
var noDM = notFound("no direct channel with this user yet: open one with mattermost.dm.open, then post again")

// errSelfDM refuses a direct channel with the account itself: Mattermost has one, but it reaches nobody else.
var errSelfDM = invalid("user_id is the connection's own account")

// dmName is the name Mattermost gives the direct channel of two users: their ids in order, joined by "__".
func dmName(a, b string) string {
	pair := []string{a, b}
	slices.Sort(pair)
	return pair[0] + "__" + pair[1]
}

// peer returns the connection's account and refuses user when it is that account.
func peer(ctx kit.Ctx, user string) (string, error) {
	me, err := account(ctx)
	if err != nil {
		return "", err
	}
	if user == me {
		return "", errSelfDM
	}
	return me, nil
}

// --- mattermost.dm.get ---

// DMGet finds the direct channel with a user among the account's channels, without creating it; with none, the
// channel is empty.
var DMGet = kit.Op[UserRef, DM]{
	ID: "mattermost.dm.get", Version: 1, Title: "Find a direct channel",
	Summary: "Find the Mattermost direct channel with user {user_id}", Targets: userTargets,
	Run: func(ctx kit.Ctx, in UserRef) (DM, error) {
		me, err := peer(ctx, in.UserID)
		if err != nil {
			return DM{}, err
		}
		var raw []mmChannel
		if err := do(ctx, ctx.Request("GET", "/users/me/channels"), &raw); err != nil {
			return DM{}, err
		}
		name := dmName(me, in.UserID)
		for _, c := range raw {
			if c.Type == "D" && c.Name == name && c.DeleteAt == 0 && ValidID(c.ID) {
				return DM{ChannelID: c.ID, UserID: in.UserID}, nil
			}
		}
		return DM{UserID: in.UserID}, nil
	},
}

// findDM reads the direct channel with user through the declared read of mattermost.dm.get.
func findDM(ctx kit.Ctx, user string) (string, error) {
	var dm DM
	if err := kit.ReadOp(ctx, DMGet.ID, UserRef{UserID: user}, &dm); err != nil {
		return "", err
	}
	if !ValidID(dm.ChannelID) { // the read ran on this input; its user is not compared, as Slack's (dm.go there)
		return "", noDM
	}
	return dm.ChannelID, nil
}

// --- mattermost.dm.open ---

// DMOpen opens (or finds) the direct channel with a user and returns it. Nothing reaches the user.
var DMOpen = kit.Op[UserRef, DM]{
	ID: "mattermost.dm.open", Version: 1, Title: "Open a direct channel",
	Summary: "Open a Mattermost direct channel with user {user_id}", Targets: userTargets,
	Preview: func(_ kit.Ctx, in UserRef) (kit.Preview, error) {
		return kit.Preview{Text: "Open a direct channel with Mattermost user " + in.UserID,
			RiskNotes: []string{"Nothing is sent to the user: the channel opens for this connection's account."}}, nil
	},
	Run: func(ctx kit.Ctx, in UserRef) (DM, error) {
		me, err := peer(ctx, in.UserID)
		if err != nil {
			return DM{}, err
		}
		var c mmChannel
		if err := do(ctx, ctx.Request("POST", "/channels/direct", kit.JSON([]string{me, in.UserID})), &c); err != nil {
			return DM{}, err
		}
		if !ValidID(c.ID) || c.Type != "D" || c.Name != dmName(me, in.UserID) {
			return DM{}, &kit.CallError{Code: problem.UnknownOutcome, Reason: "Mattermost did not name the direct channel it opened"}
		}
		return DM{ChannelID: c.ID, UserID: in.UserID}, nil
	},
}

// --- mattermost.dm.post.create ---

// DMPostIn is a direct message to a user.
type DMPostIn struct {
	UserRef
	Message string `json:"message" kelso:"summary_trim=60,free_text" doc:"The message (Markdown)." jsonschema:"minLength=1,maxLength=16383"`
}

// DMPostCreate posts a direct message to a user in the account's direct channel with them.
var DMPostCreate = kit.Op[DMPostIn, Post]{
	ID: "mattermost.dm.post.create", Version: 1, Title: "Send a direct message",
	Summary: `Send a Mattermost direct message to user {user_id}: "{message|trim:60}"`, Targets: userTargets,
	Preview: func(ctx kit.Ctx, in DMPostIn) (kit.Preview, error) {
		if err := checkMessage(in.Message); err != nil {
			return kit.Preview{}, err
		}
		ch, err := findDM(ctx, in.UserID)
		if err != nil {
			return kit.Preview{}, err
		}
		return kit.Preview{Text: "Send a direct message to Mattermost user " + in.UserID + " (channel " + ch + ")",
			After: in.Message, RiskNotes: []string{"Mattermost notifies the user; only the two of you can read it."}}, nil
	},
	Run: func(ctx kit.Ctx, in DMPostIn) (Post, error) {
		if err := checkMessage(in.Message); err != nil {
			return Post{}, err
		}
		ch, err := findDM(ctx, in.UserID)
		if err != nil {
			return Post{}, err
		}
		var p mmPost
		if err := sendPost(ctx, map[string]string{"channel_id": ch, "message": in.Message}, &p); err != nil {
			return Post{}, err
		}
		return created(p, ch, "")
	},
}
