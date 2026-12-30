package mattermost

import (
	"bytes"
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// The kinds of changes to posts that exist already (23 Poll specs): edits, deletions and reactions.
//
//	mattermost.post.changed          message.edited, message.deleted and message.reacted in one channel
//	mattermost.post.account_changed  the same in every channel of the account, across its teams
//
// The poll is the one of mattermost.post.created (and its fan-out, mattermost.post.mention_created's): the since
// listing returns every post whose update_at moved, and an edit, a deletion and a reaction all move it. The WebSocket
// pushes the same changes as post_edited, post_deleted, reaction_added and reaction_removed. An event has one id
// however it arrives:
//
//   - message.edited: version edit_at, which only a change of the text, the files or the attachments moves. The item
//     is the post as it is now. Mattermost doesn't say who edited it.
//   - message.deleted: version the deleted content's (edit_at, or create_at for a post never edited). A pushed
//     deletion carries no time, so the event's is when kelso saw it. The item is the post's ids, never its text.
//     Deleting a thread's root deletes its replies: the server pushes the root's deletion alone, the poll lists all.
//   - message.reacted: version the reaction's update_at (when it was added or removed). The item is the post's id and
//     channel with reaction. The actor is who reacted.
//
// The poll can't tell everything the WebSocket does. The listing names the reactions a post has, not those taken
// back, so a removal made while the socket was down is lost (the socket's reconnect is a gap). And it doesn't say
// what moved update_at, so an edit or a reaction counts as new only while update_at is within creationWindow of it, as
// a creation does: one made during a longer outage, on a post touched again later than that, is lost too.
//
// Mattermost keeps the text before an edit as a deleted post under another id (original_id names the post): that is
// no deletion, and is skipped.

// Kind names.
const (
	KindPostChanged        = "mattermost.post.changed"
	KindPostAccountChanged = "mattermost.post.account_changed"
)

// The change kinds.
var (
	PostChanged        kit.WatchKind = changeWatch{kind: KindPostChanged}
	PostAccountChanged kit.WatchKind = changeWatch{kind: KindPostAccountChanged, account: true}
)

// WebSocket events of a change.
const (
	eventEdited          = "post_edited"
	eventDeleted         = "post_deleted"
	eventReactionAdded   = "reaction_added"
	eventReactionRemoved = "reaction_removed"
)

type changeWatch struct {
	kind    string
	account bool // every channel of the account, else the one the arguments name
}

func (w changeWatch) Spec() kit.WatchSpec {
	s := kit.WatchSpec{Kind: w.kind, Op: "mattermost.post.list@1", Item: ItemPost, Args: json.RawMessage(watchArgsSchema),
		Events: []string{"message.deleted", "message.edited", "message.reacted"}}
	if w.account {
		s.Op, s.Args = "mattermost.account.post.list@1", json.RawMessage(accountArgsSchema)
	}
	return s
}

// Canonicalize is mattermost.post.created's, or an account-wide kind's: no arguments.
func (w changeWatch) Canonicalize(ctx kit.Ctx, args map[string]any) (map[string]any, error) {
	if w.account {
		return accountWatch{}.Canonicalize(ctx, args)
	}
	return postWatch{}.Canonicalize(ctx, args)
}

// OpInput is the read op's input for the watch (kit.WatchOpInput).
func (w changeWatch) OpInput(args map[string]any) map[string]any {
	if w.account {
		return accountWatch{which: AccountAll}.OpInput(args)
	}
	return args
}

// PostReaction is one reaction added to a post or removed from it.
type PostReaction struct {
	EmojiName string `json:"emoji_name"`
	UserID    string `json:"user_id"`
	Action    string `json:"action"` // ReactionAdded or ReactionRemoved
}

// Reaction actions.
const (
	ReactionAdded   = "added"
	ReactionRemoved = "removed"
)

// postRef is the item of a deletion or a reaction: the post by its ids, without its text. A pushed reaction doesn't
// name the post's author and thread, so a reaction's item never does.
type postRef struct {
	ID        string        `json:"id"`
	ChannelID string        `json:"channel_id"`
	UserID    string        `json:"user_id,omitempty"`
	RootID    string        `json:"root_id,omitempty"`
	Reaction  *PostReaction `json:"reaction,omitempty"`
}

// Normalize turns one page into events, oldest first. It sends nothing.
func (w changeWatch) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	if page.Status != 0 && (page.Status < 200 || page.Status > 299) {
		return nil, ErrPage
	}
	var raw struct {
		accountPage
		Posts map[string]json.RawMessage `json:"posts"`
	}
	if json.Unmarshal(bytes.TrimSpace(page.Body), &raw) != nil {
		return nil, ErrPage
	}
	channel, _ := page.Args["channel_id"].(string)
	if !w.account && !ValidID(channel) {
		return nil, ErrPage
	}
	host := connHost(ctx)
	if page.Streamed || raw.Event != nil && raw.Order == nil {
		return w.pushed(page.Body, channel, host)
	}
	if w.account {
		if raw.ChannelID == nil || !ValidID(*raw.ChannelID) {
			return nil, ErrPage // a poll page without the channel the broker asked for
		}
		channel = *raw.ChannelID
	}
	if raw.Posts == nil {
		return nil, ErrPage
	}
	var out []kit.Event
	for id, b := range raw.Posts {
		var p mmPost
		if json.Unmarshal(b, &p) != nil || p.ID != id {
			out = append(out, kit.UnusableItem()) // a post that doesn't parse, or filed under another id: never guessed at
			continue
		}
		if p.ChannelID != channel {
			return nil, ErrForeignChannel
		}
		out = append(out, listedChanges(p, host)...)
	}
	slices.SortFunc(out, func(a, b kit.Event) int {
		return cmp.Or(a.Time.Compare(b.Time), cmp.Compare(a.Subject.ID, b.Subject.ID), cmp.Compare(a.EventVersion(), b.EventVersion()))
	})
	return out, nil
}

// listedChanges are the changes a listed post shows.
func listedChanges(p mmPost, host string) []kit.Event {
	if p.OriginalID != "" {
		return nil
	}
	if p.DeleteAt != 0 {
		if e, ok := deletedEvent(p); ok {
			return []kit.Event{e}
		}
		return nil
	}
	var out []kit.Event
	if e, ok := editedEvent(p, host); ok {
		out = append(out, e)
	}
	for _, r := range p.Metadata.Reactions {
		if !recent(p, r.at()) || r.PostID != p.ID {
			continue
		}
		if e, ok := reactedEvent(p.ChannelID, r, ReactionAdded, host); ok {
			out = append(out, e)
		}
	}
	return out
}

// recent reports whether a post's last change is within creationWindow of a change made at.
func recent(p mmPost, at int64) bool { return at > 0 && p.UpdateAt <= at+creationWindow.Milliseconds() }

// pushed turns one WebSocket event into at most one event.
func (w changeWatch) pushed(body []byte, channel, host string) ([]kit.Event, error) {
	var ev wsEvent
	if json.Unmarshal(body, &ev) != nil {
		return nil, ErrPage
	}
	// lost is the answer for a post or a reaction that doesn't parse.
	var lost []kit.Event
	if ValidID(ev.Broadcast.ChannelID) && (w.account || ev.Broadcast.ChannelID == channel) {
		lost = []kit.Event{kit.UnusableItem()}
	}
	var e kit.Event
	var ok bool
	var of string // the channel of the post or reaction carried
	switch ev.Event {
	case eventEdited, eventDeleted:
		var p mmPost
		if json.Unmarshal([]byte(ev.Data.Post), &p) != nil {
			return lost, nil
		}
		if of = p.ChannelID; ev.Event == eventEdited {
			e, ok = editedEvent(p, host)
		} else {
			e, ok = deletedEvent(p)
		}
	case eventReactionAdded, eventReactionRemoved:
		var r mmReaction
		if json.Unmarshal([]byte(ev.Data.Reaction), &r) != nil {
			return lost, nil
		}
		// The channel is the broadcast's; a reaction that names one too must agree.
		of = cmp.Or(r.ChannelID, ev.Broadcast.ChannelID)
		action := ReactionAdded
		if ev.Event == eventReactionRemoved {
			action = ReactionRemoved
		}
		e, ok = reactedEvent(of, r, action, host)
	default:
		return nil, nil
	}
	if !ValidID(of) || of != ev.Broadcast.ChannelID || !w.account && of != channel {
		return nil, ErrForeignChannel
	}
	if !ok {
		return nil, nil
	}
	return []kit.Event{e}, nil
}

// editedEvent is a post's last edit; false for a post never edited, and for one touched long after it (a pin, a
// reaction), whose edit was reported when it was made.
func editedEvent(p mmPost, host string) (kit.Event, bool) {
	if !recent(p, p.EditAt) {
		return kit.Event{}, false
	}
	e, ok := postEvent(p, host)
	if e.Unusable {
		return e, ok
	}
	e.Type, e.Actor, e.Changes = "message.edited", nil, nil
	e.Version, e.Time = strconv.FormatInt(p.EditAt, 10), time.UnixMilli(p.EditAt).UTC()
	return e, ok
}

// deletedEvent is a post's deletion. Its version is of the content deleted, the only one both a pushed deletion (the
// post as it was before) and a listed one carry; the variant tells it from the edit of that version.
func deletedEvent(p mmPost) (kit.Event, bool) {
	if p.OriginalID != "" {
		return kit.Event{}, false
	}
	if !ValidID(p.ID) || p.CreateAt <= 0 {
		return kit.UnusableItem(), true
	}
	ref := postRef{ID: p.ID, ChannelID: p.ChannelID}
	if ValidID(p.UserID) {
		ref.UserID = p.UserID
	}
	if ValidID(p.RootID) {
		ref.RootID = p.RootID
	}
	b, err := json.Marshal(ref)
	e := kit.Event{Type: "message.deleted", Subject: kit.Subject{Type: ItemPost, ID: p.ID}, Deleted: true, Item: b,
		Version: strconv.FormatInt(cmp.Or(p.EditAt, p.CreateAt), 10), Variant: variantDeleted}
	if p.DeleteAt > 0 {
		e.Time = time.UnixMilli(p.DeleteAt).UTC()
	}
	return e, err == nil
}

// emojiNameRE is an emoji's name as the server takes it for a reaction (model.Reaction.IsValid).
var emojiNameRE = regexp.MustCompile(`^[a-zA-Z0-9_+-]{1,64}$`)

// The variants of an event's id (id_variants in the manifest), each said by the event's type.
const (
	variantDeleted  = "deleted"
	variantReaction = "reaction"
)

// reactedEvent is a reaction added to a post of channel, or removed from it. Its id has the reaction's time and no word
// on who reacted, with which emoji or whether it was added: a data rule or a thin event hides those. So two reactions to
// a post in one millisecond are one event.
func reactedEvent(channel string, r mmReaction, action, host string) (kit.Event, bool) {
	if !ValidID(r.PostID) || !ValidID(r.UserID) || !emojiNameRE.MatchString(r.EmojiName) || r.at() <= 0 {
		return kit.UnusableItem(), true
	}
	b, err := json.Marshal(postRef{ID: r.PostID, ChannelID: channel,
		Reaction: &PostReaction{EmojiName: r.EmojiName, UserID: r.UserID, Action: action}})
	e := kit.Event{Type: "message.reacted", Subject: kit.Subject{Type: ItemPost, ID: r.PostID}, Item: b,
		Version: strconv.FormatInt(r.at(), 10), Variant: variantReaction,
		Time: time.UnixMilli(r.at()).UTC(), Actor: &kit.Actor{ID: r.UserID}, Changes: []string{"reactions"}}
	if host != "" {
		e.Subject.URL = "https://" + host + "/_redirect/pl/" + r.PostID
	}
	return e, err == nil
}
