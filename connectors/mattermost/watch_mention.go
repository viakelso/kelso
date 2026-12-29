package mattermost

import (
	"encoding/json"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// mattermost.post.mentioned (23 Poll specs): the posts of one channel that mention
// the connection's own account by its username (@name), a person's or a bot account's.
//
//	mattermost.post.mentioned  message.created for a post mentioning the account (chat; about 1 s over the
//	                           WebSocket, 30 s polled)
//
// It is mattermost.post.created filtered: the same arguments ({"channel_id"}), poll, stream and item, so a post both
// kinds report has one event id. A post mentions the account when its message has @ and the account's username
// (case-insensitive) not preceded by a letter or digit (an e-mail address isn't a mention), followed by anything but
// another username character; trailing dots, hyphens and underscores (@alex. or @alex_) still mention it, as
// Mattermost reads them. The polled and the streamed post are matched by the same rule, so both give the same
// answer: Mattermost's own list of the users a post notifies (a "posted" event's mentions) also counts channel-wide
// mentions (@channel, @all, @here) and the account's own mention keys, which a polled post doesn't carry, so it isn't
// used. Posts the server wrote for a change (a join, a header change: a non-empty type) are never mentions.
//
// The username is the identity probe's label of the account (kit.Connection.AccountName, /username of /users/me).
// Without it (no probe reported yet) a page can't be filtered and is refused (ErrPage), never passed whole.

// KindPostMentioned is the mention watch kind's name.
const KindPostMentioned = "mattermost.post.mentioned"

// PostMentioned is the mattermost.post.mentioned watch kind.
var PostMentioned kit.WatchKind = mentionWatch{}

type mentionWatch struct{}

func (mentionWatch) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: KindPostMentioned, Op: "mattermost.post.list@1", Item: ItemPost,
		Args: json.RawMessage(watchArgsSchema), Events: []string{"message.created"}}
}

// Canonicalize is mattermost.post.created's: one channel, by id.
func (mentionWatch) Canonicalize(ctx kit.Ctx, args map[string]any) (map[string]any, error) {
	return postWatch{}.Canonicalize(ctx, args)
}

// Normalize is mattermost.post.created's, keeping the posts that mention the connection's username.
func (mentionWatch) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	name := accountName(ctx)
	if name == "" {
		return nil, ErrPage
	}
	evs, err := postWatch{}.Normalize(ctx, page)
	if err != nil {
		return nil, err
	}
	out := evs[:0]
	for _, e := range evs {
		var p Post
		if json.Unmarshal(e.Item, &p) == nil && p.Type == "" && mentions(p.Message, name) {
			out = append(out, e)
		}
	}
	return out, nil
}

// accountName is the connection's username in lower case, or "" when there is no context or it doesn't look like a
// Mattermost username.
func accountName(ctx kit.Ctx) string {
	if ctx == nil {
		return ""
	}
	n := strings.ToLower(ctx.Connection().AccountName)
	if n == "" || len(n) > 64 || strings.IndexFunc(n, func(r rune) bool { return !usernameChar(r) }) >= 0 {
		return ""
	}
	return n
}

// usernameChar is a character of a Mattermost username (lower-cased).
func usernameChar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-'
}

// mentions reports whether message mentions the lower-case username name (see the kind's comment).
func mentions(message, name string) bool {
	lower := strings.ToLower(message)
	for i := 0; ; {
		j := strings.IndexByte(lower[i:], '@')
		if j < 0 {
			return false
		}
		at := i + j
		i = at + 1
		if at > 0 {
			if prev := rune(lower[at-1]); prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' {
				continue // an e-mail address
			}
		}
		end := i
		for end < len(lower) && usernameChar(rune(lower[end])) {
			end++
		}
		word := lower[i:end]
		if word == name || strings.TrimRight(word, "._-") == name {
			return true
		}
	}
}
