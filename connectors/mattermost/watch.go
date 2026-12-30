package mattermost

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// The watch kind (09 Watch specs, 23 Per connector). The broker holds the server's WebSocket and polls a channel's
// posts with the manifest's poll spec; it runs no code of this package. The gateway calls Canonicalize when a watch
// is created and Normalize on each page of an accepted batch.
//
//	mattermost.post.created  new posts in one channel, thread replies included: message.created (chat; about 1 s
//	                         over the WebSocket, 30 s polled)
//
// The canonical arguments are the channel alone, by id: {"channel_id": "…"}. Channel ids are unique on a server and
// a connection is one server (its config host), so no team or workspace argument is needed to tell sources apart.
// The WebSocket pushes only the channels the account is a member of, while a public channel of its teams is readable
// without joining it: a watch on such a channel gets no pushes and is fed by the poll alone (within 30 s).
//
// Two kinds of page reach Normalize:
//
//   - a poll page: Mattermost's post list for GET /channels/{channel_id}/posts?since=…, {"order": [ids, newest
//     first], "posts": {id: post}}, every post created, edited or deleted since the cursor;
//   - a streamed page: one WebSocket event as the server pushed it, {"event": "posted", "data": {"post": "<the post
//     as a JSON string>", …}, "broadcast": {"channel_id": …}, "seq": n}, already filtered by the broker on its
//     broadcast channel. Events other than "posted" (typing, edits, reactions, status, hello) are no change. A
//     "posted" event whose post names another channel than its broadcast is ErrForeignChannel (the intake counts
//     it): the broker filtered on the broadcast, so the post's channel must agree before its content is used. A page
//     is streamed when it is marked Streamed, or when it has an "event" and no "order".
//
// Every page must carry the source's arguments (kit.RawPage.Args): a page without a valid channel_id is ErrPage, and
// a polled or streamed post of another channel than the source's is ErrForeignChannel, so no event is ever keyed or
// filed by what the page itself says.
//
// Edits, deletions and reactions are the change kinds' (watch_change.go).
//
// An event's subject is the post (item type mattermost.post, the read ops' identity), its version the post's
// create_at: the same post polled and streamed gives one event id. Deleted posts and changes are not creations: a
// deleted post is skipped, and a polled post whose update_at is more than creationWindow after its create_at (an old
// post edited, reacted to or pinned, which Mattermost's since listing returns again) is skipped, so touching an old
// message doesn't announce it as new. A post the server wrote for a change (a join, a header change: a non-empty type) is still a
// message.created, with "type" in changes and its type in the item. The connection's own posts come back too (the
// actor is its user id): an app that answers messages must skip its own.
//
// # The poll contract it uses
//
// The manifest's watches section (api/manifests/mattermost/v1.yaml, the same as testdata/watch_section.json) uses
// two poll-contract features: render: unix_ms on its since cursor (integer Unix milliseconds, Mattermost's since
// parameter and update_at, the overlap subtracted as overlap_s × 1000 and start_s rendering the first poll in
// milliseconds), and item.order (item.list names the "posts" object and item.order the "order" array of its keys,
// so the items are the members the array names, in its order; manifest.ItemIDsOf reads them the same way). An
// optional refinement remains: with the poll's cursor on kit.RawPage (the since value the request carried),
// Normalize would emit a polled post only when its create_at is at or past the cursor minus the overlap, instead of
// creationWindow.
//
// Stream outages. The since listing returns everything since the cursor, thread replies included, so the reconcile
// poll after an outage misses nothing. Mattermost can replay a socket's missed events to a client that reconnects
// with its connection id and last seq, but the contract's resume pointer is one value, so the manifest declares
// none and relies on the poll.

// KindPostCreated is the watch kind's name; ItemPost its item type (the post read ops' identity type).
const (
	KindPostCreated = "mattermost.post.created"
	ItemPost        = "mattermost.post"
)

// eventPosted is the WebSocket event of a new post.
const eventPosted = "posted"

// ErrPage is returned by Normalize for a page the poll spec or the stream can't have produced: not JSON, a failed
// status, or neither a post list nor a WebSocket event. Posts that don't parse are skipped instead.
var ErrPage = errors.New("mattermost: a watch page is not a post list or a WebSocket event")

// ErrForeignChannel is returned by Normalize for a streamed "posted" event whose broadcast channel is missing or
// isn't the channel of the post it carries. It carries no content.
var ErrForeignChannel = errors.New("mattermost: a streamed post of another channel than its broadcast")

// Watches returns the connector's watch kinds, as Connector registers them.
func Watches() []kit.WatchKind {
	return []kit.WatchKind{PostCreated, PostMentioned, PostDMCreated, PostMentionCreated, PostChanged, PostAccountChanged}
}

// PostCreated is the mattermost.post.created watch kind.
var PostCreated kit.WatchKind = postWatch{}

type postWatch struct{}

// watchArgsSchema is the watch arguments' JSON Schema: one channel, by id.
const watchArgsSchema = `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
	`"properties":{"channel_id":{"type":"string","pattern":"^[a-z0-9]{26}$",` +
	`"description":"The channel's 26-character id (mattermost.channel.list shows it). Names are not resolved."}},` +
	`"required":["channel_id"],"additionalProperties":false}`

func (postWatch) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: KindPostCreated, Op: "mattermost.post.list@1", Item: ItemPost,
		Args: json.RawMessage(watchArgsSchema), Events: []string{"message.created"}}
}

// Canonicalize accepts {"channel_id": id}; an id is its own canonical form (as the channel target's canonicaliser).
// A name, another argument or a missing channel is invalid_input.
func (postWatch) Canonicalize(_ kit.Ctx, args map[string]any) (map[string]any, error) {
	for k := range args {
		if k != "channel_id" {
			return nil, invalid("unknown watch argument; the only one is channel_id")
		}
	}
	ch, ok := args["channel_id"].(string)
	if !ok || !ValidID(ch) {
		return nil, invalid("channel_id is the channel's 26-character id; names are not resolved")
	}
	return map[string]any{"channel_id": ch}, nil
}

// wsEvent is a WebSocket event as the server pushes it.
type wsEvent struct {
	Event string `json:"event"`
	Data  struct {
		Post     string `json:"post"`
		Reaction string `json:"reaction"` // reaction_added and reaction_removed (watch_change.go)
	} `json:"data"`
	Broadcast struct {
		ChannelID string `json:"channel_id"`
	} `json:"broadcast"`
}

// pageShape is enough of a page to tell a post list from a WebSocket event.
type pageShape struct {
	Order *json.RawMessage `json:"order"`
	Posts *json.RawMessage `json:"posts"`
	Event *string          `json:"event"`
}

// Normalize turns one page into message.created events, oldest first. It sends nothing.
func (postWatch) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	if page.Status != 0 && (page.Status < 200 || page.Status > 299) {
		return nil, ErrPage
	}
	body := bytes.TrimSpace(page.Body)
	if len(body) == 0 || body[0] != '{' {
		return nil, ErrPage
	}
	var shape pageShape
	if json.Unmarshal(body, &shape) != nil {
		return nil, ErrPage
	}
	channel, _ := page.Args["channel_id"].(string)
	if !ValidID(channel) {
		return nil, ErrPage // the source's arguments are missing: the page can't be tied to a channel
	}
	host := connHost(ctx)
	if page.Streamed || (shape.Event != nil && shape.Order == nil) {
		return normalizeEvent(body, channel, host)
	}
	if shape.Posts == nil {
		return nil, ErrPage
	}
	var raw struct {
		Posts map[string]json.RawMessage `json:"posts"`
	}
	if json.Unmarshal(body, &raw) != nil {
		return nil, ErrPage
	}
	var posts []mmPost
	unusable := 0
	for id, b := range raw.Posts {
		var p mmPost
		if json.Unmarshal(b, &p) != nil || p.ID != id {
			unusable++ // a post that doesn't parse, or filed under another id: never guessed at
			continue
		}
		if p.ChannelID != channel {
			return nil, ErrForeignChannel
		}
		if !createdRecently(p) {
			continue // an old post back in the listing because it was edited, reacted to or pinned: no creation
		}
		posts = append(posts, p)
	}
	slices.SortFunc(posts, func(a, b mmPost) int { return cmp.Or(cmp.Compare(a.CreateAt, b.CreateAt), cmp.Compare(a.ID, b.ID)) })
	out := make([]kit.Event, 0, len(posts)+unusable)
	for range unusable {
		out = append(out, kit.UnusableItem())
	}
	for _, p := range posts {
		if ev, ok := postEvent(p, host); ok {
			out = append(out, ev)
		}
	}
	return out, nil
}

// creationWindow is how long after its creation a post the since listing returns still counts as new. The listing
// returns every post whose update_at is past the cursor, and Mattermost moves update_at on an edit, a reaction and a
// pin, so an old post comes back whenever someone touches it; it is a creation only while update_at is within this
// window of create_at. The poll runs every 10 to 30 s with a 5 s overlap, so a new post is seen well inside it
// unless polling stalls for longer; a post that is both missed that long and changed later is then left to the
// stream (which pushes every "posted" event) rather than re-announced on every later touch. Normalize gets no cursor
// (kit.RawPage), so it can't compare create_at with the cursor itself; that request is in the post-merge list.
const creationWindow = 5 * time.Minute

// createdRecently reports whether a polled post's last change is within creationWindow of its creation.
func createdRecently(p mmPost) bool {
	return p.UpdateAt <= p.CreateAt+creationWindow.Milliseconds()
}

// normalizeEvent turns one WebSocket event into at most one event.
func normalizeEvent(body []byte, channel, host string) ([]kit.Event, error) {
	var ev wsEvent
	if json.Unmarshal(body, &ev) != nil {
		return nil, ErrPage
	}
	if ev.Event != eventPosted {
		return nil, nil
	}
	var p mmPost
	if json.Unmarshal([]byte(ev.Data.Post), &p) != nil {
		if ev.Broadcast.ChannelID != channel {
			return nil, nil
		}
		return []kit.Event{kit.UnusableItem()}, nil
	}
	if !ValidID(ev.Broadcast.ChannelID) || p.ChannelID != ev.Broadcast.ChannelID || p.ChannelID != channel {
		return nil, ErrForeignChannel
	}
	if e, ok := postEvent(p, host); ok {
		return []kit.Event{e}, nil
	}
	return nil, nil
}

// postEvent makes a post's message.created event, or reports false for a post that isn't a live post with ids and a
// creation time.
func postEvent(p mmPost, host string) (kit.Event, bool) {
	if p.DeleteAt != 0 {
		return kit.Event{}, false
	}
	if !ValidID(p.ID) || !ValidID(p.ChannelID) || p.CreateAt <= 0 || (p.RootID != "" && !ValidID(p.RootID)) {
		return kit.UnusableItem(), true
	}
	item, err := json.Marshal(projectPost(p))
	if err != nil {
		return kit.Event{}, false
	}
	e := kit.Event{
		Type:    "message.created",
		Subject: kit.Subject{Type: ItemPost, ID: p.ID},
		Version: strconv.FormatInt(p.CreateAt, 10),
		Time:    time.UnixMilli(p.CreateAt).UTC(),
		Item:    item,
	}
	if host != "" {
		e.Subject.URL = "https://" + host + "/_redirect/pl/" + p.ID
	}
	if ValidID(p.UserID) {
		e.Actor = &kit.Actor{ID: p.UserID}
	}
	if p.Type != "" {
		e.Changes = []string{"type"}
	}
	return e, true
}

// hostRE is the manifest's config pattern for the host.
var hostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// connHost returns the connection's host for permalinks, or "" when there is no ctx or no valid host.
func connHost(ctx kit.Ctx) string {
	if ctx == nil {
		return ""
	}
	h := ctx.Connection().Config["host"]
	if len(h) > 253 || !hostRE.MatchString(h) {
		return ""
	}
	return h
}
