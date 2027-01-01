package slack

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Pseudo-drafts (1.23.0; 09 Items kelso keeps alive). Slack's Web API has no drafts, so the fallback to Slack's MCP
// server's draft tool is a message scheduled far ahead (chat.scheduleMessage): Slack keeps it unsent in the account's
// scheduled messages, where the person sees, edits, sends or deletes it, and kelso lists, reads, deletes and sends it
// now. A draft posts by itself at its post time if nobody sends or deletes it first: the connection's setting
// draft_days says how far ahead (default 119, at most 120, Slack's bound for post_at), and every preview and listing
// says when.
//
// Kept alive (09 Items kelso keeps alive): a draft made through kelso never posts by itself.
// Every draft says when kelso renews it (renews_at, the setting draft_renew_days before it would post, 7 days by
// default); the gateway's keeper runs slack.draft.renew on it from then on (manifest keep; no agent can call it),
// which schedules a copy draft_days ahead first and deletes the old one after, until a renewal succeeds. kelso's
// record of a draft (its conversation, id, post time and the digest of its text) is the proof that it is one: a
// renewal doesn't ask the age rule below. Every scheduled message kelso makes is kept or gone: each post time is a
// fingerprint (DraftPostAt), recorded before Slack is asked (kit.Tentative), so an answer that is lost, a gateway
// that stopped or an audit entry that failed is reconciled by finding exactly that message (conversation, post
// time, text digest), and a renewal adopts the copy an earlier one asked for rather than making another.
//
// A draft kelso can renew no longer is deleted (slack.draft.discard, manifest keep.end): left, it would post itself.
//
// Which scheduled messages are drafts: those whose post time is at least draft_days days, less draftSkew and
// MaxJitter, after
// Slack created them. draftSkew allows for the difference between kelso's clock (which sets post_at) and Slack's
// (which sets date_created). A message the person scheduled in Slack for sooner is no draft: slack.draft.delete and
// slack.draft.send refuse it.

const (
	cfgDraftDays          = "draft_days"
	cfgDraftRenewDays     = "draft_renew_days"
	defaultDraftDays      = 119
	defaultDraftRenewDays = 7
	// maxDraftDays is Slack's bound: chat.scheduleMessage refuses a post_at more than 120 days ahead (time_too_far).
	maxDraftDays = 120
	// draftSkew is the clock difference between kelso and Slack the draft test allows.
	draftSkew = time.Hour
	// MaxJitter bounds the jitter taken off a draft's post time (DraftPostAt): the post time is a fingerprint kelso
	// finds the draft by when an answer is lost, and the jitter keeps it off the round times a person schedules at.
	MaxJitter = 15 * time.Minute
)

// draftDays reads the connection's draft_days: a count from 1 to maxDraftDays.
func draftDays(c kit.Connection) (int, error) {
	n, err := kit.CountSetting(c, cfgDraftDays, defaultDraftDays)
	if err != nil {
		return 0, err
	}
	if n > maxDraftDays {
		return 0, &kit.CallError{Code: problem.Conflict, Reason: "the connection's draft_days setting is more than " +
			strconv.Itoa(maxDraftDays) + ", the most days ahead Slack schedules a message"}
	}
	return n, nil
}

// draftTimes reads draft_days and draft_renew_days: a draft must be renewed after it is made, so draft_renew_days is
// fewer than draft_days.
func draftTimes(c kit.Connection) (days, renew int, err error) {
	if days, err = draftDays(c); err != nil {
		return 0, 0, err
	}
	if renew, err = kit.CountSetting(c, cfgDraftRenewDays, defaultDraftRenewDays); err != nil {
		return 0, 0, err
	}
	if renew >= days {
		return 0, 0, &kit.CallError{Code: problem.Conflict, Reason: "the connection's draft_renew_days setting (" +
			strconv.Itoa(renew) + ") is not fewer than its draft_days (" + strconv.Itoa(days) + "): a draft would be renewed before it is made"}
	}
	return days, renew, nil
}

// isDraft reports whether a scheduled message created at created and posting at postAt is a draft under days:
// days ahead, less the clock skew allowed and a draft's jitter.
func isDraft(created, postAt int64, days int) bool {
	return postAt-created >= int64(days)*86400-int64((draftSkew+MaxJitter)/time.Second)
}

// DraftPostAt is the post time of a draft saved or copied at now: days ahead, less a jitter under MaxJitter that
// a hash of the conversation, the text and the instant (to the nanosecond) picks, so the exact second is the draft's
// fingerprint (with its conversation and text). Never past days ahead, so never past Slack's bound.
func DraftPostAt(channel, text string, now time.Time, days int) int64 {
	sum := sha256.Sum256([]byte(channel + "\x00" + textKey(text) + "\x00" + strconv.FormatInt(now.UnixNano(), 10)))
	j := int64(binary.BigEndian.Uint32(sum[:4]) % uint32(MaxJitter/time.Second))
	return now.Add(time.Duration(days)*24*time.Hour).Unix() - j
}

func rfc3339(unix int64) string { return time.Unix(unix, 0).UTC().Format(time.RFC3339) }

// --- slack.draft.create ---

// DraftCreateIn saves a draft.
type DraftCreateIn struct {
	Channel string `json:"channel" kelso:"summary,target" doc:"Conversation id of the draft: C… or G… (channel, public or private) or D… (direct message)" jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
	Text    string `json:"text" kelso:"summary_trim=60,free_text" doc:"The draft's text (Slack mrkdwn; <@U…> mentions a user)" jsonschema:"minLength=1,maxLength=40000,pattern=\\S"`
	Thread  string `json:"thread_ts,omitempty" kelso:"summary" doc:"A reply draft in the thread of this message (its ts). Slack's listing of scheduled messages doesn't name it: pass it to slack.draft.send again" jsonschema:"pattern=^[0-9]+[.][0-9]+$,maxLength=24"`
}

// Draft is a saved draft.
type Draft struct {
	ID       string `json:"id"`
	Channel  string `json:"channel"`
	ThreadTS string `json:"thread_ts,omitempty"`
	// PostsAt is when Slack would post the draft by itself (RFC 3339, UTC); kelso renews it before.
	PostsAt string `json:"posts_at"`
	// RenewsAt is when kelso starts renewing the draft (draft_renew_days before PostsAt): a renewal replaces it with a
	// copy of a new id.
	RenewsAt string `json:"renews_at"`
	// Digest identifies the draft's text (SHA-256, hex, of the text with Slack's entities for &, < and > undone):
	// a renewal finds by it a copy an earlier renewal made.
	Digest string `json:"digest"`
	// Released is set, in place of the other fields but the conversation, when a renewal finds the draft
	// rescheduled in Slack to post sooner than kelso's record: it posts then, and kelso no longer keeps it.
	Released string `json:"released,omitempty"`
}

// textKey is a scheduled message's text as compared: Slack keeps &, < and > as entities, so a text listed back
// compares equal to the text sent.
func textKey(text string) string { return kit.PlainText(text) }

// TextDigest is Draft.Digest of a text: kelso finds a draft and the copy a renewal asked for by it.
func TextDigest(text string) string { return kit.TextDigest(text) }

func previewDraft(ctx kit.Ctx, in DraftCreateIn) (kit.Preview, error) {
	days, renew, err := draftTimes(ctx.Connection())
	if err != nil {
		return kit.Preview{}, err
	}
	at := rfc3339(DraftPostAt(in.Channel, in.Text, now(ctx), days))
	p := kit.Preview{After: in.Text, Text: "Save a draft in " + where(in.Channel) + ", scheduled for " + at}
	if in.Thread != "" {
		p.Text += ", as a reply in the thread of message " + in.Thread
	}
	p.RiskNotes = append([]string{"Nothing is sent now. Slack keeps the draft in the account's scheduled messages " +
		"(slack.draft.list shows it), scheduled for " + at + "; kelso renews it from " + strconv.Itoa(renew) +
		" days before, so it doesn't post by itself while kelso runs."}, textNotes(in.Text)...)
	return p, nil
}

// DraftCreate saves a draft: chat.scheduleMessage with post_at draft_days ahead. Unfurling is off, parse none and
// link_names false, as for a post.
var DraftCreate = kit.Op[DraftCreateIn, Draft]{
	ID: "slack.draft.create", Version: 1, Title: "Save a draft",
	Summary: `Save a Slack draft in channel {channel}: "{text|trim:60}"`,
	Targets: channelTargets,
	Preview: previewDraft,
	Run: func(ctx kit.Ctx, in DraftCreateIn) (Draft, error) {
		days, renew, err := draftTimes(ctx.Connection())
		if err != nil {
			return Draft{}, err
		}
		at := DraftPostAt(in.Channel, in.Text, now(ctx), days)
		// The tentative item: slack.draft.renew's input that finds this draft by its fingerprint (no id yet).
		t := map[string]any{"channel": in.Channel, "posts_at": rfc3339(at), "pending_at": rfc3339(at),
			"digest": TextDigest(in.Text)}
		if in.Thread != "" {
			t["thread_ts"] = in.Thread
		}
		return schedule(ctx, in, at, renew, t)
	},
}

// schedule saves in as a draft posting at at: the tentative record first (kit.Tentative, committed by the
// gateway before anything is asked), then chat.scheduleMessage. An answer that is lost (no answer, a transient one,
// or one kelso can't read, such as ok without the id: Slack may have saved it) is never retracted but reconciled by
// the listing: a scheduled message of the conversation with the same text at exactly at is the one it made; none
// means none was made yet (the tentative record stays: the keeper looks twice); a listing that fails too leaves the
// outcome unknown (the tentative record stays for the keeper).
func schedule(ctx kit.Ctx, in DraftCreateIn, at int64, renew int, tentative map[string]any) (Draft, error) {
	if err := kit.Tentative(ctx, tentative); err != nil {
		return Draft{}, err
	}
	body := map[string]any{"channel": in.Channel, "text": in.Text, "post_at": at, "unfurl_links": false,
		"unfurl_media": false, "parse": "none", "link_names": false}
	if in.Thread != "" {
		body["thread_ts"] = in.Thread
	}
	var raw struct {
		envelope
		Channel string      `json:"channel"`
		ID      string      `json:"scheduled_message_id"`
		PostAt  unixSeconds `json:"post_at"`
	}
	err := call(ctx, ctx.Request("POST", "/chat.scheduleMessage", kit.JSON(body)), &raw)
	if err == nil && raw.ID == "" {
		err = kit.ErrUpstreamBody // ok without the id confirms nothing: the listing decides
	}
	if err != nil {
		if !mayBeDone(err) {
			// Slack's answer refused it: nothing was made. Retracting is tidiness (the keeper would drop the record
			// after two absent looks), so its own failure doesn't change the answer.
			_ = kit.Retract(ctx)
			return Draft{}, err
		}
		items, lerr := scheduled(ctx, in.Channel)
		if lerr != nil {
			return Draft{}, &kit.CallError{Code: problem.UnknownOutcome, Reason: "Slack's answer to saving the draft was " +
				"lost or unreadable and its scheduled messages couldn't be read: the draft may be saved without kelso " +
				"keeping it; look in slack.draft.list for it (scheduled for " + rfc3339(at) + ") and delete it"}
		}
		key := textKey(in.Text)
		for _, m := range items {
			if m.Channel == in.Channel && m.postAt == at && textKey(m.Text) == key {
				return draftOf(m, in.Thread, renew), nil
			}
		}
		if errors.Is(err, kit.ErrUpstreamBody) {
			// Slack answered yes in a shape kelso can't read: the listing not showing it yet proves nothing.
			return Draft{}, &kit.CallError{Code: problem.UnknownOutcome, Reason: "Slack answered saving the draft in a " +
				"shape kelso can't read, and its scheduled messages don't show it: Slack may have saved it all the " +
				"same; kelso keeps looking for it, so check slack.draft.list (scheduled for " + rfc3339(at) +
				") before saving it again"}
		}
		return Draft{}, kit.NotDone(err)
	}
	posts, channel := int64(raw.PostAt), raw.Channel
	if posts == 0 {
		posts = at
	}
	if channel == "" {
		channel = in.Channel
	}
	return Draft{ID: raw.ID, Channel: channel, ThreadTS: in.Thread, PostsAt: rfc3339(posts),
		RenewsAt: rfc3339(posts - int64(renew)*86400), Digest: TextDigest(in.Text)}, nil
}

// unixSeconds is a Unix time in seconds that Slack writes as a JSON number or as a string of digits:
// chat.scheduleMessage answers post_at as a number, though its documentation shows a string. null is zero.
type unixSeconds int64

func (u *unixSeconds) UnmarshalJSON(b []byte) error {
	var v any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		return err
	}
	var s string
	switch v := v.(type) {
	case nil:
		*u = 0
		return nil
	case json.Number:
		s = v.String()
	case string:
		s = v
	default:
		return errors.New("slack: a Unix time is neither a number nor a string")
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return err
	}
	*u = unixSeconds(n)
	return nil
}

// listed is a scheduled message as op code compares it: an item of slack.draft.list with its post time in seconds.
type listed struct {
	ScheduledItem
	postAt int64
}

// scheduled reads all of a conversation's scheduled messages of the account through the declared read
// slack.draft.list, page by page.
func scheduled(ctx kit.Ctx, channel string) ([]listed, error) {
	var out []listed
	cursor := ""
	for {
		var page kit.Page[ScheduledItem]
		if err := kit.ReadOp(ctx, DraftList.ID, DraftListIn{Channel: channel, PageInput: kit.PageInput{Limit: 100, Cursor: cursor}}, &page); err != nil {
			return nil, err
		}
		for _, it := range page.Items {
			t, err := time.Parse(time.RFC3339, it.PostsAt)
			if err != nil {
				return nil, &kit.CallError{Code: problem.Internal, Reason: "a listed post time"}
			}
			out = append(out, listed{ScheduledItem: it, postAt: t.Unix()})
		}
		if cursor = page.Next; cursor == "" {
			return out, nil
		}
	}
}

// draftOf is the Draft a listed scheduled message is, in thread.
func draftOf(m listed, thread string, renew int) Draft {
	return Draft{ID: m.ID, Channel: m.Channel, ThreadTS: thread, PostsAt: rfc3339(m.postAt),
		RenewsAt: rfc3339(m.postAt - int64(renew)*86400), Digest: TextDigest(m.Text)}
}

// --- slack.draft.list and slack.draft.get ---

// ScheduledItem is a scheduled message of the account: a draft or one scheduled to post sooner.
type ScheduledItem struct {
	ID      string `json:"id"`
	Channel string `json:"channel"`
	Text    string `json:"text"`
	Created string `json:"created"`
	PostsAt string `json:"posts_at"`
	// Draft says it is a draft (posting draft_days or more after it was created), not a message scheduled sooner.
	Draft bool `json:"draft"`
}

type slackScheduled struct {
	ID      string `json:"id"`
	Channel string `json:"channel_id"`
	Text    string `json:"text"`
	PostAt  int64  `json:"post_at"`
	Created int64  `json:"date_created"`
}

type scheduledPage struct {
	envelope
	Messages []slackScheduled `json:"scheduled_messages"`
}

func projectScheduled(m slackScheduled, days int) ScheduledItem {
	return ScheduledItem{ID: m.ID, Channel: m.Channel, Text: m.Text, Created: rfc3339(m.Created),
		PostsAt: rfc3339(m.PostAt), Draft: isDraft(m.Created, m.PostAt, days)}
}

// DraftListIn lists the account's scheduled messages.
type DraftListIn struct {
	kit.PageInput
	Channel string `json:"channel,omitempty" kelso:"summary,target" doc:"Only this conversation's (its id); all conversations' when left out" jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
}

// DraftList lists the account's scheduled messages, drafts marked (chat.scheduledMessages.list). Slack lists only
// the messages this account scheduled.
var DraftList = kit.Op[DraftListIn, kit.Page[ScheduledItem]]{
	ID: "slack.draft.list", Version: 1, Title: "List drafts", Summary: "List Slack drafts and scheduled messages of {connection}",
	Targets: channelTargets,
	Run: func(ctx kit.Ctx, in DraftListIn) (kit.Page[ScheduledItem], error) {
		days, err := draftDays(ctx.Connection())
		if err != nil {
			return kit.Page[ScheduledItem]{}, err
		}
		var raw scheduledPage
		req := ctx.Request("GET", "/chat.scheduledMessages.list", kit.QueryIf("channel", in.Channel),
			kit.Query("limit", kit.Limit(in.Limit, 100, 100)), kit.QueryIf("cursor", in.Cursor))
		if err := call(ctx, req, &raw); err != nil {
			return kit.Page[ScheduledItem]{}, err
		}
		page := kit.Page[ScheduledItem]{Items: make([]ScheduledItem, 0, len(raw.Messages)), Complete: true}
		for _, m := range raw.Messages {
			page.Items = append(page.Items, projectScheduled(m, days))
		}
		if next := raw.Metadata.NextCursor; next != "" {
			page.Next, page.Complete = next, false
		}
		return page, nil
	},
}

// DraftRef names one scheduled message.
type DraftRef struct {
	Channel string `json:"channel" kelso:"summary,target" doc:"Conversation id of the draft: C… or G… (channel, public or private) or D… (direct message)" jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
	ID      string `json:"id" kelso:"summary" doc:"The draft's id (Q…), as slack.draft.create and slack.draft.list give it" jsonschema:"pattern=^Q[A-Z0-9]+$,minLength=2,maxLength=32"`
}

var errNoDraft = &kit.CallError{Code: problem.NotFound, Reason: "no scheduled message of this account with that id in that conversation"}

// DraftGet reads one scheduled message of the account: the conversation's listing, page by page (Slack's cursor),
// until the id turns up. not_found when it isn't there: sent (by Slack at its time, or by slack.draft.send) or
// deleted.
var DraftGet = kit.Op[DraftRef, ScheduledItem]{
	ID: "slack.draft.get", Version: 1, Title: "Get a draft", Summary: "Read Slack draft {id} in channel {channel}",
	Targets: channelTargets,
	Run: func(ctx kit.Ctx, in DraftRef) (ScheduledItem, error) {
		days, err := draftDays(ctx.Connection())
		if err != nil {
			return ScheduledItem{}, err
		}
		cursor := ""
		for {
			var raw scheduledPage
			req := ctx.Request("GET", "/chat.scheduledMessages.list", kit.Query("channel", in.Channel),
				kit.Query("limit", 100), kit.QueryIf("cursor", cursor))
			if err := call(ctx, req, &raw); err != nil {
				return ScheduledItem{}, err
			}
			for _, m := range raw.Messages {
				if m.ID == in.ID && m.Channel == in.Channel {
					return projectScheduled(m, days), nil
				}
			}
			if cursor = raw.Metadata.NextCursor; cursor == "" {
				return ScheduledItem{}, errNoDraft
			}
		}
	},
}

// findDraft reads a draft through slack.draft.get and refuses a message scheduled sooner: only drafts are deleted
// or sent by the draft ops.
func findDraft(ctx kit.Ctx, ref DraftRef) (ScheduledItem, error) {
	var it ScheduledItem
	if err := kit.ReadOp(ctx, DraftGet.ID, ref, &it); err != nil {
		return ScheduledItem{}, err
	}
	if !it.Draft {
		return ScheduledItem{}, &kit.CallError{Code: problem.InvalidInput, Reason: "id: a message scheduled to post at " +
			it.PostsAt + ", not a draft; the draft ops leave it alone"}
	}
	return it, nil
}

// --- slack.draft.delete ---

// Deleted names a deleted draft.
type Deleted struct {
	ID      string `json:"id"`
	Channel string `json:"channel"`
}

// DraftDelete deletes a draft (chat.deleteScheduledMessage) after reading it: a message scheduled sooner is refused.
var DraftDelete = kit.Op[DraftRef, Deleted]{
	ID: "slack.draft.delete", Version: 1, Title: "Delete a draft",
	Summary: "Delete Slack draft {id} in channel {channel}",
	Targets: channelTargets,
	Preview: func(ctx kit.Ctx, in DraftRef) (kit.Preview, error) {
		it, err := findDraft(ctx, in)
		if err != nil {
			return kit.Preview{}, err
		}
		return kit.Preview{Before: it.Text, Text: "Delete draft " + in.ID + " in " + where(in.Channel) +
			" (it would post at " + it.PostsAt + ")", RiskNotes: []string{"Nothing reaches anyone; the draft's text is gone."}}, nil
	},
	Run: func(ctx kit.Ctx, in DraftRef) (Deleted, error) {
		if _, err := findDraft(ctx, in); err != nil {
			return Deleted{}, err
		}
		body := map[string]any{"channel": in.Channel, "scheduled_message_id": in.ID}
		var raw envelope
		if err := call(ctx, ctx.Request("POST", "/chat.deleteScheduledMessage", kit.JSON(body)), &raw); err != nil {
			return Deleted{}, err
		}
		return Deleted{ID: in.ID, Channel: in.Channel}, nil
	},
}

// --- slack.draft.send ---

// DraftSendIn sends a draft now.
type DraftSendIn struct {
	DraftRef
	Thread string `json:"thread_ts,omitempty" kelso:"summary" doc:"For a reply draft, the thread it replies in (its parent's ts, as given to slack.draft.create): Slack's listing doesn't keep it" jsonschema:"pattern=^[0-9]+[.][0-9]+$,maxLength=24"`
}

var errSendAfterDelete = &kit.CallError{Code: problem.UnknownOutcome,
	Reason: "the draft was deleted, then posting its text failed: Slack may or may not have posted it; check the conversation, and its text is no longer a draft"}

// DraftSend sends a draft now: it reads the draft (refusing a message scheduled sooner), deletes it, then posts its
// text with chat.postMessage, as slack.message.post does. Deleting first means a draft can never post twice (now
// and at its post time); a failure of the post after the delete is unknown_outcome and says the draft is gone.
var DraftSend = kit.Op[DraftSendIn, Posted]{
	ID: "slack.draft.send", Version: 1, Title: "Send a draft now",
	Summary: "Send Slack draft {id} in channel {channel} now",
	Targets: channelTargets,
	Preview: func(ctx kit.Ctx, in DraftSendIn) (kit.Preview, error) {
		it, err := findDraft(ctx, in.DraftRef)
		if err != nil {
			return kit.Preview{}, err
		}
		p := kit.Preview{After: it.Text, Text: "Send draft " + in.ID + " in " + where(in.Channel) + " now"}
		if in.Thread != "" {
			p.Text += ", as a reply in the thread of message " + in.Thread
		}
		p.RiskNotes = append([]string{"Every member of the conversation can read it, and Slack notifies those it mentions."},
			textNotes(it.Text)...)
		return p, nil
	},
	Run: func(ctx kit.Ctx, in DraftSendIn) (Posted, error) {
		it, err := findDraft(ctx, in.DraftRef)
		if err != nil {
			return Posted{}, err
		}
		del := map[string]any{"channel": in.Channel, "scheduled_message_id": in.ID}
		var env envelope
		if err := call(ctx, ctx.Request("POST", "/chat.deleteScheduledMessage", kit.JSON(del)), &env); err != nil {
			return Posted{}, err
		}
		body := map[string]any{"channel": in.Channel, "text": it.Text, "unfurl_links": false, "unfurl_media": false,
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
			if mayBeDone(err) {
				return Posted{}, errSendAfterDelete
			}
			return Posted{}, &kit.CallError{Code: problem.Conflict, Reason: "the draft was deleted, then Slack refused to post its text: " + err.Error()}
		}
		return Posted{Channel: raw.Channel, TS: raw.TS, ThreadTS: raw.Message.ThreadTS}, nil
	},
}

// --- slack.draft.renew ---

// DraftRenewIn is kelso's record of a draft it keeps (manifest keep), which only the gateway's keeper gives
// slack.draft.renew: the op is keeper-only, never an agent's (pkg/manifest keep.go).
type DraftRenewIn struct {
	Channel string `json:"channel" kelso:"summary,target" doc:"Conversation id of the draft" jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
	ID      string `json:"id,omitempty" kelso:"summary" doc:"The draft's id; none for a tentative draft (its save's answer never recorded), found by pending_at" jsonschema:"pattern=^Q[A-Z0-9]+$,maxLength=32"`
	Thread  string `json:"thread_ts,omitempty" doc:"For a reply draft, the thread it replies in: Slack's listing doesn't keep it, and the copy is scheduled in it" jsonschema:"pattern=^[0-9]+[.][0-9]+$,maxLength=24"`
	PostsAt string `json:"posts_at" doc:"When the draft was to post, as kelso recorded it: one rescheduled in Slack to post sooner is released" jsonschema:"format=date-time,maxLength=40"`
	Digest  string `json:"digest" doc:"The digest of the draft's text, as kelso recorded it" jsonschema:"pattern=^[0-9a-f]{64}$"`
	// PendingAt is the fingerprint (exact post time) of a draft kelso asked Slack for but never recorded the
	// answer of: the copy an earlier renewal made, or, without an id, the draft a save made (kit.Tentative).
	PendingAt string `json:"pending_at,omitempty" doc:"The exact post time of a copy (or, without id, the draft) kelso asked for but never recorded" jsonschema:"format=date-time,maxLength=40"`
}

// DraftRenew renews a draft kelso keeps before it would post by itself: a copy of it (its text, in its
// conversation and thread) scheduled draft_days ahead at a fresh fingerprint, then the old one deleted. It reads
// the conversation's scheduled messages (slack.draft.list) first; kelso's record (the input) is the proof the draft
// is one, so the age rule doesn't apply. A copy kelso may have made is only ever the message at the exact
// fingerprint recorded (pending_at) with the draft's conversation and text, never another of the person's:
//
//   - the draft, and no pending copy: the copy's fingerprint is recorded on the item (kit.Tentative), the copy
//     scheduled (an answer that is lost is reconciled by the listing), then the old one deleted. When that delete
//     fails, the listing decides: the old one gone means its answer was lost (done); still there, the copy is
//     deleted again and the renewal fails; a copy that won't go either stays pending for the next renewal, so no
//     text is lost. When Slack says the old one is gone already (the person sent or deleted it meanwhile), the copy
//     is deleted too and the draft is gone;
//   - the pending copy is there: adopted, not made again, and the old one deleted as above;
//   - the draft rescheduled in Slack to post sooner than kelso's record: released, so the gateway stops keeping it
//     and tells the owner; a pending copy is deleted first;
//   - neither the draft nor the pending copy: not_found (sent or deleted in Slack), so the gateway stops keeping it.
//
// Without an id (a tentative draft) only the pending fingerprint is looked for: found, it is adopted; absent, it is
// not_found, and the keeper looks again before it drops the record.
var DraftRenew = kit.Op[DraftRenewIn, Draft]{
	ID: "slack.draft.renew", Version: 1, Title: "Renew a draft",
	Summary: "Renew Slack draft {id} in channel {channel}",
	Targets: channelTargets,
	// Never held for approval (the keeper's renewal is decided by kelso.keeper), but a write has a preview.
	Preview: func(ctx kit.Ctx, in DraftRenewIn) (kit.Preview, error) {
		return kit.Preview{Text: "Renew kept draft " + in.ID + " in " + where(in.Channel) + ": a copy scheduled " +
			"draft_days ahead replaces it", RiskNotes: []string{"Nothing is sent now; the draft gets a new id."}}, nil
	},
	Run: renewDraft,
}

func renewDraft(ctx kit.Ctx, in DraftRenewIn) (Draft, error) {
	days, renew, err := draftTimes(ctx.Connection())
	if err != nil {
		return Draft{}, err
	}
	recorded, err := unixOf("posts_at", in.PostsAt)
	if err != nil {
		return Draft{}, err
	}
	var pendingAt int64
	if in.PendingAt != "" {
		if pendingAt, err = unixOf("pending_at", in.PendingAt); err != nil {
			return Draft{}, err
		}
	}
	items, err := scheduled(ctx, in.Channel)
	if err != nil {
		return Draft{}, err
	}
	old, pending := renewState(items, in, pendingAt)
	switch {
	case old == nil && pending == nil:
		return Draft{}, errNoDraft
	case old == nil:
		return draftOf(*pending, in.Thread, renew), nil
	case old.postAt < recorded:
		if pending != nil {
			if err := deleteScheduled(ctx, in.Channel, pending.ID); err != nil && !gone(err) {
				return Draft{}, err
			}
		}
		return Draft{Channel: in.Channel, ThreadTS: in.Thread, Released: "draft " + in.ID + " was rescheduled in Slack to post at " +
			rfc3339(old.postAt) + ", sooner than kelso's " + in.PostsAt + ": it posts then, and kelso no longer keeps it"}, nil
	}
	copy := pending
	if copy == nil {
		at := DraftPostAt(in.Channel, old.Text, now(ctx), days)
		d, err := schedule(ctx, DraftCreateIn{Channel: in.Channel, Text: old.Text, Thread: in.Thread}, at, renew,
			map[string]any{"pending_at": rfc3339(at), "digest": TextDigest(old.Text)}) // of the copy: the person may have edited the draft
		if err != nil {
			return Draft{}, err
		}
		copy = &listed{ScheduledItem: ScheduledItem{ID: d.ID, Channel: d.Channel, Text: old.Text}, postAt: at}
	}
	if err := deleteScheduled(ctx, in.Channel, old.ID); err != nil {
		if gone(err) {
			// Gone before this delete: the person sent or deleted it while the copy was made. The copy goes too.
			if uerr := deleteScheduled(ctx, in.Channel, copy.ID); uerr != nil && !gone(uerr) {
				return Draft{}, uerr // the copy stays pending: the next renewal deals with it
			}
			return Draft{}, errNoDraft
		}
		after, lerr := scheduled(ctx, in.Channel)
		if lerr != nil {
			return Draft{}, err // the copy stays pending: the next renewal adopts it
		}
		if still, _ := renewState(after, in, 0); still != nil {
			if uerr := deleteScheduled(ctx, in.Channel, copy.ID); uerr != nil && !gone(uerr) {
				return Draft{}, &kit.CallError{Code: problem.Transient, Reason: "the draft was copied to " + copy.ID +
					", then neither it nor the copy could be deleted; the next renewal goes on with the copy"}
			}
			return Draft{}, kit.NotDone(err)
		}
	}
	return draftOf(*copy, in.Thread, renew), nil
}

// --- slack.draft.discard ---

// Discarded names what slack.draft.discard ended.
type Discarded struct {
	ID      string `json:"id,omitempty"`
	Channel string `json:"channel"`
	// Released is set when the draft was left alone: the person rescheduled it in Slack to post sooner than kelso's
	// record, so it is a message of theirs that posts then.
	Released string `json:"released,omitempty"`
	// Gone is set when deletion was not confirmed for every recorded part. An absent pending copy may never have
	// been created, or it may have been posted or deleted. Anything still scheduled is deleted all the same.
	Gone bool `json:"gone,omitempty"`
}

// DraftDiscard deletes a draft kelso can renew no longer, before it would post by itself (manifest keep.end): the
// draft, and the copy a renewal may have made (pending_at). It asks for these two alone (find): the
// broker names no other message and shows no text. Only the gateway runs it, on its record of the draft, so the age rule
// doesn't apply. One the person rescheduled to post sooner stays.
var DraftDiscard = kit.Op[DraftRenewIn, Discarded]{
	ID: "slack.draft.discard", Version: 1, Title: "Discard a draft",
	Summary: "Delete Slack draft {id} in channel {channel}, which kelso can no longer renew",
	Targets: channelTargets,
	Preview: func(ctx kit.Ctx, in DraftRenewIn) (kit.Preview, error) {
		return kit.Preview{Text: "Delete kept draft " + in.ID + " in " + where(in.Channel) +
			", which kelso can no longer renew", RiskNotes: []string{"Nothing reaches anyone; the draft's text is gone."}}, nil
	},
	Run: discardDraft,
}

func discardDraft(ctx kit.Ctx, in DraftRenewIn) (Discarded, error) {
	recorded, err := unixOf("posts_at", in.PostsAt)
	if err != nil {
		return Discarded{}, err
	}
	var pendingAt int64
	if in.PendingAt != "" {
		if pendingAt, err = unixOf("pending_at", in.PendingAt); err != nil {
			return Discarded{}, err
		}
	}
	old, pending, err := findKept(ctx, in, pendingAt)
	if err != nil {
		return Discarded{}, err
	}
	if old == nil && pending == nil {
		return Discarded{}, errNoDraft
	}
	out := Discarded{ID: in.ID, Channel: in.Channel, Gone: old == nil && in.ID != "" || pendingAt != 0 && pending == nil}
	del := func(id string) error {
		err := deleteScheduled(ctx, in.Channel, id)
		if gone(err) {
			out.Gone = true
			return nil
		}
		return err
	}
	if pending != nil {
		if err := del(pending.ID); err != nil {
			return Discarded{}, err
		}
		if out.ID == "" {
			out.ID = pending.ID
		}
	}
	if old == nil {
		return out, nil
	}
	if old.PostAt < recorded {
		out.Released = "draft " + in.ID + " was rescheduled in Slack to post at " + rfc3339(old.PostAt) +
			", sooner than kelso's " + in.PostsAt + ": it posts then"
		return out, nil
	}
	if err := del(old.ID); err != nil {
		return Discarded{}, err
	}
	return out, nil
}

// findKept looks for the draft in names and for its copy at pendingAt, under this op's own grant: after a withdrawal the
// connection serves the end of a draft, and no read.
func findKept(ctx kit.Ctx, in DraftRenewIn, pendingAt int64) (old, pending *slackScheduled, err error) {
	want := kit.Wanted{ID: in.ID}
	if pendingAt != 0 && in.Digest != "" {
		want.At, want.Digest = pendingAt, in.Digest
	}
	cursor := ""
	for {
		var raw scheduledPage
		if err := call(ctx, ctx.Request("GET", "/chat.scheduledMessages.list", kit.Query("channel", in.Channel), kit.Query("limit", 100),
			kit.QueryIf("cursor", cursor), kit.JSON(want)), &raw); err != nil {
			return nil, nil, err
		}
		if raw.Messages == nil {
			return nil, nil, kit.ErrUpstreamBody
		}
		for _, m := range raw.Messages {
			switch {
			case m.Channel != in.Channel:
			case in.ID != "" && m.ID == in.ID:
				old = &m
			case pendingAt != 0 && m.PostAt == pendingAt:
				pending = &m
			}
		}
		if cursor = raw.Metadata.NextCursor; cursor == "" {
			return old, pending, nil
		}
	}
}

// unixOf parses an RFC 3339 input field.
func unixOf(field, v string) (int64, error) {
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return 0, &kit.CallError{Code: problem.InvalidInput, Reason: field + ": not an RFC 3339 time"}
	}
	return t.Unix(), nil
}

// renewState finds, among a conversation's scheduled messages, the draft in names (by id) and the pending one: the
// message at exactly pendingAt in the draft's conversation with the text of kelso's record or of the draft.
func renewState(items []listed, in DraftRenewIn, pendingAt int64) (old, pending *listed) {
	for i := range items {
		if in.ID != "" && items[i].ID == in.ID && items[i].Channel == in.Channel {
			old = &items[i]
		}
	}
	if pendingAt == 0 {
		return old, nil
	}
	for i := range items {
		m := &items[i]
		if m != old && m.Channel == in.Channel && m.postAt == pendingAt &&
			(TextDigest(m.Text) == in.Digest || old != nil && textKey(m.Text) == textKey(old.Text)) {
			pending = m
		}
	}
	return old, pending
}

// deleteScheduled deletes one scheduled message.
func deleteScheduled(ctx kit.Ctx, channel, id string) error {
	var env envelope
	return call(ctx, ctx.Request("POST", "/chat.deleteScheduledMessage", kit.JSON(map[string]any{"channel": channel,
		"scheduled_message_id": id})), &env)
}

// gone reports whether a delete failed because the scheduled message is gone already.
func gone(err error) bool {
	var se *kit.Error
	return errors.As(err, &se) && se.Class == kit.ErrNotFound
}
