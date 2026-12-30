package mattermost

import (
	"bytes"
	"encoding/json"
	"slices"

	"viakelso.com/kelso/connectors/kit"
)

// The account-wide watch kinds (23 Poll specs): the account's direct messages and
// its mentions in any channel, across all its teams, with no channel to name.
//
//	mattermost.post.dm_created       message.created for every post of the account's direct and group messages
//	                                 (chat; about 1 s over the WebSocket, a poll or two (20-45 s) polled)
//	mattermost.post.mention_created  message.created for every post of any of the account's channels that mentions
//	                                 the account by its username (chat; the same)
//
// Both reuse mattermost.account.post.list as a fan-out poll (manifest each, pkg/pollspec): each poll lists the
// account's channels (GET /users/me/channels), the direct and group ones only for the DM kind (each.where), and
// reads up to 4 of them since the cycle's value, those whose last_post_at is newer than what the source delivered
// first (each.at), the rest in turns. The broker writes the channel it asked for at the page's top-level
// "channel_id", replacing whatever the service sent; Normalize keys every post by it and refuses a post of another
// channel (ErrForeignChannel), as mattermost.post.created refuses one of another channel than its argument.
//
// The WebSocket is the connection's own (a stream per connection), so the manifest's stream match names no target:
// every "posted" event of the connection reaches the source, the DM kind's only when the event's channel_type is D
// or G. Normalize checks the channel type again for a streamed post of the DM kind and the broadcast channel
// against the post's, as mattermost.post.created does. A streamed and a polled post have one event id (subject the
// post, version its create_at), the same as the channel kinds give it.
//
// The canonical arguments are none ({}): the source is the account's. The mention kind matches @username as
// mattermost.post.mentioned does (mentions), with the probe's label (kit.Connection.AccountName); without it a page
// is ErrPage, never passed whole.

// Kind names.
const (
	KindPostDMCreated      = "mattermost.post.dm_created"
	KindPostMentionCreated = "mattermost.post.mention_created"
)

// The account-wide watch kinds.
var (
	PostDMCreated      kit.WatchKind = accountWatch{kind: KindPostDMCreated, which: AccountDirect}
	PostMentionCreated kit.WatchKind = accountWatch{kind: KindPostMentionCreated, which: AccountAll, mention: true}
)

// accountArgsSchema is an account-wide kind's arguments: none.
const accountArgsSchema = `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
	`"properties":{},"additionalProperties":false}`

// directTypes are the channel types of direct and group messages, as Mattermost spells them.
var directTypes = []string{"D", "G"}

type accountWatch struct {
	kind    string
	which   string // AccountDirect or AccountAll: the op input policy sees
	mention bool
}

func (w accountWatch) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: w.kind, Op: "mattermost.account.post.list@1", Item: ItemPost,
		Args: json.RawMessage(accountArgsSchema), Events: []string{"message.created"}}
}

// Canonicalize accepts only {}: the source is the connection's account.
func (accountWatch) Canonicalize(_ kit.Ctx, args map[string]any) (map[string]any, error) {
	if len(args) > 0 {
		return nil, invalid("this watch takes no arguments: it is the account's, across all its teams")
	}
	return map[string]any{}, nil
}

// OpInput is mattermost.account.post.list's input for the watch (kit.WatchOpInput): the channels the kind reads,
// from any time (a watch reads from its start window on, which policy can't know at creation).
func (w accountWatch) OpInput(map[string]any) map[string]any {
	return map[string]any{"since": "0", "channels": w.which}
}

// accountPage is enough of a page to route it: the channel the broker wrote (a poll page) or the event (a streamed
// one).
type accountPage struct {
	ChannelID *string          `json:"channel_id"`
	Order     *json.RawMessage `json:"order"`
	Event     *string          `json:"event"`
	Data      struct {
		ChannelType string `json:"channel_type"`
	} `json:"data"`
}

// Normalize turns one page into message.created events, oldest first. It sends nothing.
func (w accountWatch) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	if page.Status != 0 && (page.Status < 200 || page.Status > 299) {
		return nil, ErrPage
	}
	name := ""
	if w.mention {
		if name = accountName(ctx); name == "" {
			return nil, ErrPage
		}
	}
	body := bytes.TrimSpace(page.Body)
	if len(body) == 0 || body[0] != '{' {
		return nil, ErrPage
	}
	var shape accountPage
	if json.Unmarshal(body, &shape) != nil {
		return nil, ErrPage
	}
	var evs []kit.Event
	var err error
	if page.Streamed || (shape.Event != nil && shape.Order == nil) {
		var ev wsEvent
		if json.Unmarshal(body, &ev) != nil {
			return nil, ErrPage
		}
		if ev.Event != eventPosted {
			return nil, nil
		}
		if !w.mention && !slices.Contains(directTypes, shape.Data.ChannelType) {
			return nil, nil // not a direct conversation's post (the broker's stream match already dropped it)
		}
		// The post's channel must be its broadcast's (normalizeEvent checks both against the channel given).
		evs, err = normalizeEvent(body, ev.Broadcast.ChannelID, connHost(ctx))
	} else {
		if shape.ChannelID == nil || !ValidID(*shape.ChannelID) {
			return nil, ErrPage // a poll page without the channel the broker asked for
		}
		evs, err = postWatch{}.Normalize(ctx, kit.RawPage{Status: page.Status, Header: page.Header, Body: page.Body,
			Args: map[string]any{"channel_id": *shape.ChannelID}})
	}
	if err != nil || !w.mention {
		return evs, err
	}
	out := evs[:0]
	for _, e := range evs {
		var p Post
		if e.Unusable { // it may have named the account
			out = append(out, e)
			continue
		}
		if json.Unmarshal(e.Item, &p) == nil && p.Type == "" && mentions(p.Message, name) {
			out = append(out, e)
		}
	}
	return out, nil
}
