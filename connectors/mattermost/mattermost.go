// Package mattermost is the Mattermost connector's Go side (09 Connectors): typed ops on connectors/kit over the
// Mattermost REST API (v4), and its watch kind (23 Events and watches). Its manifest is
// api/manifests/mattermost/v1.yaml; the gateway and the broker load the generated JSON from there, and the broker
// enforces its routes and fence without trusting this code.
//
// Ops:
//
//	mattermost.user.get           the account the token belongs to (a user or a bot)
//	mattermost.team.list          the teams the account is a member of
//	mattermost.channel.list, .get the account's channels of a team; one channel
//	mattermost.post.list, .get    a channel's posts, newest first; one post
//	mattermost.thread.get         a thread: its root post and every reply, oldest first
//	mattermost.post.create        post a message in a channel
//	mattermost.post.reply         reply in a thread
//	mattermost.post.update        edit the account's own post
//	mattermost.post.react         add a reaction to a post
//
// Watch kind (watch.go): mattermost.post.created, not yet registered (see Watches).
//
// Ids. Teams, channels, posts and users are named by Mattermost's ids: 26 characters of [a-z0-9], unique on the
// server and never changed. They are their own canonical form (CanonicalID); names ("town-square", "~town-square",
// "team/channel") are not resolved, since canonicalisation runs before the policy decision and can't call the
// service, and a name changes when someone renames the channel. Inputs use Mattermost's field names (team_id,
// channel_id, post_id, root_id): a write's bound fields are then the request's own members (06 Approval statement).
//
// Channel checks. An op that takes a post also takes its channel (channel_id), a policy target, and refuses a post
// the service places in another channel with not_found, before it returns anything (reads) or writes (edit, react).
// So a rule on a channel holds for every op that reaches one of its posts: a post id from another channel can't
// slip past it.
//
// Writes. Post and reply send one POST /posts each (wire single: the approval binds the exact request). Edit and
// react read the post first (wire multi): an edit goes ahead only for a post of the connection's own account
// (kit.Connection.Account, the pinned user id), since a system or team admin's token can edit anyone's post, and a
// reaction only for a post in the named channel. The own-post check runs here, in the gateway: the broker can't make
// it (the edit's PUT carries no author), so setup advises a token of an account that isn't an admin. Post and reply are at_most_once (a failure after the request left
// is unknown_outcome, never retried); edit and react are natural (the same edit or reaction twice leaves the same
// state). Mattermost doesn't run slash commands from POST /posts, so "/" at the start of a message is text; a
// channel-wide mention (@channel, @all, @here) notifies every member of the channel, which the preview says.
//
// Op code never sees a credential and has no HTTP client: every request goes through kit.Ctx. Service errors come
// back as *kit.Error, refined for Mattermost's own shapes by ErrorFor; messages are the kit's capped and scrubbed
// service text, never request or response bodies.
//
// # Tests
//
// The tests cover the behaviour the design states (09, 23): the catalog with risks, effects and idempotency
// (TestCatalog), error classes (TestErrorFor, FuzzErrorFor), ids as targets (TestCanonicalID and the conformance
// aliases), the channel checks (the golden cases *_other_channel), own-post edits (post_update_not_own), previews
// that write nothing and quote what they show (TestPreviews), and the golden cases of TestConformance for every
// op's requests and projections. The normaliser's golden tests on fixture pages (TestNormalizeGolden), the fuzzed
// normaliser (FuzzNormalize) and the WebSocket and since listings of the fake (TestWatchAgainstFake) cover the watch
// kind.
//
// Not in this version: OAuth sign-in, direct-message creation, files and attachments' content (a post's file ids
// and message attachments are not projected), pinning, deleting posts or reactions, user and channel search,
// slash commands, and servers served below a path.
package mattermost

import (
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// ID is the connector id; Major its manifest major version.
const (
	ID    = "mattermost"
	Major = 1
)

// Connector returns the Mattermost connector's Go side. It registers no watch kind yet (see Watches).
func Connector() kit.Connector {
	return kit.Connector{ID: ID, Major: Major, Ops: Ops(), Watches: Watches()}
}

// Ops returns every op of the connector, in catalog order.
func Ops() []kit.AnyOp {
	return []kit.AnyOp{
		UserGet, UserList,
		TeamList,
		ChannelList, ChannelGet,
		PostList, PostGet, ThreadGet,
		AccountPostList, // chat actors (account.go)
		PostCreate, PostReply, PostUpdate, PostReact,
		DMGet, DMOpen, DMPostCreate, // direct messages to a user (dm.go)
		FileUpload,                // file uploads (upload.go)
		FileInfoGet, FileDownload, // download.go
	}
}

// --- ids and targets ---

// IDLen is the length of a Mattermost id.
const IDLen = 26

// ValidID reports whether s is a Mattermost id: 26 characters of [a-z0-9]. Mattermost's ids are lower-case base32;
// the server looks them up exactly, so an upper-case spelling names nothing and is refused, not folded.
func ValidID(s string) bool {
	if len(s) != IDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// errBadID refuses a target that is not an id. Its text is fixed: the value is never quoted.
var errBadID = &kit.CallError{Code: problem.InvalidInput,
	Reason: "a Mattermost team, channel or post is named by its 26-character id; names are not resolved"}

// CanonicalID canonicalises a team, channel or post target: an id is its own canonical form. A name is not resolved
// (it would need a lookup before the policy decision, and names change); it is refused.
func CanonicalID(_ kit.Ctx, v string) (string, error) {
	if !ValidID(v) {
		return "", errBadID
	}
	return v, nil
}

var (
	teamTargets    = kit.Targets{"team_id": CanonicalID}
	channelTargets = kit.Targets{"channel_id": CanonicalID}
	postTargets    = kit.Targets{"channel_id": CanonicalID, "post_id": CanonicalID}
	replyTargets   = kit.Targets{"channel_id": CanonicalID, "root_id": CanonicalID}
)

// --- requests ---

// do sends a request and decodes the JSON answer into out (nil discards it); a non-2xx status is ErrorFor's error.
func do(ctx kit.Ctx, req *kit.Request, out any) error {
	resp, err := ctx.DoRaw(req)
	if err != nil {
		return err
	}
	return decode(ctx, resp, out)
}

// decode decodes a DoRaw response; a non-2xx status becomes ErrorFor's *kit.Error.
func decode(ctx kit.Ctx, resp *kit.Response, out any) error {
	if resp != nil && (resp.Status < 200 || resp.Status > 299) {
		return ErrorFor(resp, now(ctx))
	}
	return kit.Decode(ctx, resp, out)
}

// now returns the Ctx's clock when it has one.
func now(ctx kit.Ctx) time.Time {
	if c, ok := ctx.(kit.Clock); ok {
		return c.Now()
	}
	return time.Now()
}

// invalid is a refusal before anything is sent: the kit's invalid_input, whose fixed-text reason the caller sees
// (a *kit.Error is a service error, whose text the gateway never shows).
func invalid(msg string) *kit.CallError {
	return &kit.CallError{Code: problem.InvalidInput, Reason: msg}
}

// notFound is a refusal after a read whose answer doesn't match the input (a post of another channel). The text is
// fixed and names no content; it is the class a post the token can't see gets too.
func notFound(msg string) *kit.Error {
	return &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: msg}
}

// --- times ---

// millis renders Mattermost's Unix milliseconds as RFC 3339 in UTC, or "" for 0 (not set).
func millis(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
}
