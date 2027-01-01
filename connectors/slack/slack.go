// Package slack is the Slack connector's Go side (09 Connectors): typed ops over the Slack Web API on connectors/kit.
// Its manifest is api/manifests/slack/v1.yaml; the broker enforces it without trusting this code.
//
// Ops:
//
//   - slack.channel.list: channels the credential can see (conversations.list);
//   - slack.channel.get: one channel (conversations.info);
//   - slack.message.list: a channel's history (conversations.history) or one thread (conversations.replies);
//   - slack.message.post: post a message or a thread reply (chat.postMessage), an outward write.
//
// Users and edits (write.go, user.go) and the watch kind (watch.go):
//
//   - slack.user.list, slack.user.get: the workspace's users (users.list, users.info);
//   - slack.message.update: edit a message the credential posted (chat.update), an outward write;
//   - slack.reaction.add: react to a message (reactions.add); the message is timestamp or ts (an alias, as the
//     other ops and the events' subject args name it);
//   - slack.message.created: new messages in a channel, from the socket-mode stream and conversations.history
//     polls (Watches).
//
// Every read declares its item identity; a message's is its ts scoped by its channel. A watch's and a target's
// channel is a conversation id: a user id would be canonicalised to its DM channel, which needs a lookup, and the
// gateway runs no lookup before the policy decision (target_unresolved), so a user id stays unresolved. The
// edit and the reaction have two targets, the channel and the message's ts (Slack's six-digit spelling only); a ts
// names one message only together with its channel, so a rule about one message names both.
//
// Reads are sent as GET with the arguments in the query; no read is a POST (slack.dm.get finds a direct
// conversation in conversations.list, dm.go, so only the write slack.dm.open sends conversations.open). Slack answers most errors with HTTP 200 and {"ok": false, "error": "<code>"}; every call
// goes through call, which maps the code to a kit error class (errorFor). Link unfurling is always off for posted
// messages: an unfurl makes Slack fetch every URL in the text, which would turn a post into a request to any host.
//
// Field maps and authorship. Message text, channel names, topics and purposes are free text; their authors are the
// message's user, the channel's creator and the topic's or purpose's setter. A bot or webhook message has no user
// (only bot_id), so its text has an empty author: it matches no author rule and is never treated as trusted. Ops
// project no blocks, attachments or files; a message whose content is only there comes back with Slack's
// fallback text. A projected string field that is not free text, an author or a scope must be a structured id
// or time (TestFieldMapsCoverOutputs), so a new field can't reach the caller unscreened.
//
// Posting. slack.message.post is an outward write with flow public_sink, so the taint gate asks before a post in
// a session that read untrusted content (07 Taint gate). It is at_most_once: a failure after which Slack may have
// posted (a transient class) is returned as unknown_outcome, never as a retryable transient. The gateway keeps the
// general rule as well: it never retries an at_most_once write and reports any failure after the request left as
// unknown_outcome (09 Idempotency, 03). Its bind field, channel, is a JSON body field rather than a path or query
// parameter: in v1 the broker binds the exact request through rh (wire: single), approvals build bh from bind, and
// the approval card shows and signs the channel.
//
// Like every connector, the package imports only connectors/kit, api and the standard library. It never sees a
// credential.
//
// # Tests
//
// Where the connector's behaviour is tested:
//
//   - "ok:false maps to the core error classes" and "errorFor classes a 200 with ok:false": TestErrorFor,
//     FuzzErrorFor, TestServiceFaults;
//   - "the catalog: ops with their risk, effects and idempotency": TestCatalog;
//   - "every declared request is a method of Slack's API with its documented verb; a read op only reads":
//     TestRoutes;
//   - "reads: projections, cursor paging, threads, and no undeclared request": the golden cases of TestConformance
//     (paged lists, thread replies, projections) and TestPagingFollowsCursors;
//   - "post and reply: request shapes, previews; a preview writes nothing; not a member is refused; a channel
//     name or blank text is refused": TestPostWritesOnceAndPreviewWritesNothing and the golden cases;
//   - "a missing scope is forbidden": the golden case message_post_missing_scope;
//   - "internal_error on chat.postMessage is unknown_outcome": TestServiceFaults (here for every transient class);
//   - "the page shape is {items, next, complete} for every list op": TestPageShape.
//
// A user's view (userview.go, watch_user.go) is auth.get, search, reaction list and remove, mark
// read, direct messages and thread replies, over the oauth_user variant's user token.
//
// Not in this version: unread counts, user groups and delete. The channel target accepts conversation ids only;
// posting to a user by id is its own op (slack.dm.message.post, dm.go), which reads the user's direct conversation
// first.
package slack

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// ID is the connector id; Major its manifest major version.
const (
	ID    = "slack"
	Major = 1
)

// Connector returns the Slack connector's Go side.
func Connector() kit.Connector {
	return kit.Connector{ID: ID, Major: Major, Ops: []kit.AnyOp{ChannelList, ChannelGet, LinkResolve, MessageList, ChannelActivityList, MessagePost,
		UserList, UserGet, MessageUpdate, ReactionAdd, AuthGet, SearchMessages, ReactionList, ReactionRemove,
		ConversationMark, DMMessageList, ThreadGet, FileInfo, FileDownload, DMGet, DMOpen, DMMessagePost,
		FileUpload, FilesUpload, DraftCreate, DraftList, DraftGet, DraftDelete, DraftSend, DraftRenew,
		DraftDiscard}, Watches: Watches()} // FileUpload: upload.go; FilesUpload: several files (upload_files.go)
}

// channelID is a conversation id: C… (channel), G… (private channel or group DM) or D… (DM). The input schemas
// use the same shape (pattern ^[CGD][A-Z0-9]+$ with a length of 7 to 24); kit's jsonschema tag can't hold the
// repetition braces, which contain a comma.
var channelID = regexp.MustCompile(`^[CGD][A-Z0-9]{6,23}$`)

// canonicalChannel is the channel target's canonicaliser. Conversation ids have one spelling, so the canonical
// form is the id itself; anything else (a #name, a user id) is unresolved rather than guessed.
func canonicalChannel(_ kit.Ctx, v string) (string, error) {
	if !channelID.MatchString(v) {
		return "", errNotChannel
	}
	return v, nil
}

type constError string

func (e constError) Error() string { return string(e) }

const errNotChannel = constError("slack: not a conversation id")

var channelTargets = kit.Targets{"channel": canonicalChannel}

// --- the Web API call ---

// envelope is what every Web API response carries.
type envelope struct {
	OK       bool   `json:"ok"`
	Error    string `json:"error"`
	Needed   string `json:"needed"`
	Metadata struct {
		NextCursor string `json:"next_cursor"`
	} `json:"response_metadata"`
}

func (e *envelope) env() *envelope { return e }

// enveloped is a response type that embeds envelope.
type enveloped interface{ env() *envelope }

// call sends one Web API request and decodes the response into out. A non-2xx status is classified by the kit
// (kit.ErrorFor); a 2xx body that is not JSON is kit.ErrUpstreamBody; ok:false is mapped by errorFor.
func call(ctx kit.Ctx, req *kit.Request, out enveloped) error {
	resp, err := ctx.DoRaw(req)
	if err != nil {
		return err
	}
	if err := kit.Decode(ctx, resp, out); err != nil {
		return err
	}
	switch env := out.env(); {
	case env.OK:
		return nil
	case env.Error == "":
		// An empty body, null, or an object without ok: not a Web API answer.
		return kit.ErrUpstreamBody
	default:
		return errorFor(resp, env, now(ctx))
	}
}

// mayBeDone reports whether a write that failed may have been done all the same: no answer, a transient one, or a
// 2xx answer kelso can't read (kit.ErrUpstreamBody: Slack did the write and answered in a shape kelso doesn't
// expect). Only Slack's refusal proves nothing was done. The write's outcome is then unknown, so no caller retries
// it into a duplicate.
func mayBeDone(err error) bool {
	var se *kit.Error
	if errors.As(err, &se) {
		return se.Class == kit.ErrTransient
	}
	var ce *kit.CallError
	return !errors.As(err, &ce) || ce.Code == problem.UnknownOutcome || ce.Code == problem.Transient ||
		ce.Code == problem.UpstreamError
}

func now(ctx kit.Ctx) time.Time {
	if c, ok := ctx.(kit.Clock); ok {
		return c.Now()
	}
	return time.Now()
}

// Slack error codes (the "error" of an ok:false answer) by class. Codes not listed are invalid_input.
var (
	authCodes = []string{"not_authed", "invalid_auth", "account_inactive", "token_revoked", "token_expired", "app_uninstalled",
		"no_such_token", "not_allowed_token_type_for_auth"}
	forbiddenCodes = []string{"missing_scope", "not_allowed_token_type", "no_permission", "access_denied",
		"ekm_access_denied", "team_access_not_granted", "enterprise_is_restricted", "two_factor_setup_required",
		"not_in_channel", "is_archived", "channel_is_archived", "restricted_action", "restricted_action_read_only_channel",
		"restricted_action_thread_only_channel", "restricted_action_non_threadable_channel",
		"posting_to_general_channel_denied", "cant_update_message", "cant_delete_message", "edit_window_closed",
		"message_limit_exceeded", "team_not_allowed"}
	notFoundCodes = []string{"channel_not_found", "message_not_found", "thread_not_found", "user_not_found",
		"users_not_found", "bot_not_found", "team_not_found", "file_not_found", "no_such_subteam",
		"invalid_scheduled_message_id"}
	rateCodes      = []string{"ratelimited", "rate_limited"}
	conflictCodes  = []string{"already_reacted", "no_reaction", "already_in_channel", "name_taken", "duplicate_message"}
	transientCodes = []string{"internal_error", "fatal_error", "service_unavailable", "request_timeout", "timeout"}
)

// codePattern is what a Slack error code looks like. A value that doesn't match (an echoed token, free text) is
// never quoted: the message says unknown_error instead.
var (
	codePattern  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	scopePattern = regexp.MustCompile(`^[a-z][a-z0-9_.:-]{0,63}(,[a-z][a-z0-9_.:-]{0,63}){0,15}$`)
)

// errorFor maps an ok:false answer to a classified error (09 Catalog conventions: errors). The message is Slack's
// error code, and for missing_scope the scopes Slack says are needed; the reason, what the caller sees, is the same
// for a code errorFor knows; both are quoted only when they have the
// shape of a code or a scope list, so a body that echoes a credential or content never reaches an error. A
// transient failure of an at-most-once write is still transient here: the gateway, not the connector, turns it
// into unknown_outcome. An invalid_cursor is the kit's cursor_invalid.
func errorFor(resp *kit.Response, env *envelope, at time.Time) error {
	code := env.Error
	if !codePattern.MatchString(code) {
		code = "unknown_error"
	}
	if code == "invalid_cursor" {
		return kit.ErrCursorInvalid
	}
	msg := code
	if code == "missing_scope" && scopePattern.MatchString(env.Needed) {
		msg += " (needed: " + env.Needed + ")"
	}
	e := &kit.Error{Class: kit.ErrInvalidInput, Status: resp.Status, Message: kit.Scrub(msg, kit.MaxErrorMessage)}
	known := true
	switch {
	case slices.Contains(authCodes, code):
		e.Class = kit.ErrAuthInvalid
	case slices.Contains(forbiddenCodes, code):
		e.Class = kit.ErrSourceForbidden
	case slices.Contains(notFoundCodes, code):
		e.Class = kit.ErrNotFound
	case slices.Contains(rateCodes, code):
		e.Class, e.RetryAfter = kit.ErrRateLimited, kit.RetryAfter(resp.Header, at)
	case slices.Contains(conflictCodes, code):
		e.Class = kit.ErrConflict
	case slices.Contains(transientCodes, code):
		e.Class = kit.ErrTransient
	default:
		known = false
	}
	if known {
		// A code of the lists above is shown to the caller (the call's detail), with a word on the two that say the
		// connection's token can't do this: an op the catalog offers to any account still needs the scopes of the
		// variant the connection signed in with. An unknown code may be anything code-shaped, so it stays in the log.
		e.Reason = msg
		switch code {
		case "missing_scope":
			e.Reason += ": the connection's Slack token lacks the scope (a bot install has fewer scopes than a person's sign-in)"
		case "not_allowed_token_type":
			e.Reason += ": Slack doesn't take this connection's kind of token for the method (a bot's or a person's)"
		}
	}
	return e
}

// --- shared projections ---

// tsTime renders a Slack timestamp ("1768469400.000100") as an RFC 3339 UTC time, or "" when it isn't one.
func tsTime(ts string) string {
	sec, _, ok := strings.Cut(ts, ".")
	if !ok {
		return ""
	}
	n, err := strconv.ParseInt(sec, 10, 64)
	if err != nil || n <= 0 || n > 1<<40 {
		return ""
	}
	return time.Unix(n, 0).UTC().Format(time.RFC3339)
}

// unixTime renders a Unix time in seconds as RFC 3339 UTC, or "" for zero.
func unixTime(n int64) string {
	if n <= 0 || n > 1<<40 {
		return ""
	}
	return time.Unix(n, 0).UTC().Format(time.RFC3339)
}
