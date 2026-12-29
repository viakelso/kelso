package mattermost

import (
	"cmp"
	"slices"
	"strconv"

	"viakelso.com/kelso/connectors/kit"
)

// --- mattermost.account.post.list ---

// Which channels mattermost.account.post.list reads.
const (
	// AccountDirect is the account's direct and group messages, which belong to no team.
	AccountDirect = "direct"
	// AccountAll is every channel of the account, in every team, direct and group messages included.
	AccountAll = "all"
)

// AccountPostsIn reads the recent posts of the account's channels across its teams.
type AccountPostsIn struct {
	Since    string `json:"since" kelso:"summary" doc:"Only posts created or changed after this time, in Unix milliseconds (Mattermost's update_at)" jsonschema:"pattern=^[0-9]+$,maxLength=15"`
	Channels string `json:"channels,omitempty" kelso:"summary" doc:"Which channels: direct (direct and group messages, the default) or all (every channel of every team of the account)" jsonschema:"enum=direct|all"`
	kit.PageInput
	kit.View
}

// AccountPostPage is a page of posts, channel by channel (the channels with the newest activity first, each
// channel's posts newest first). Limit and the cursor page over channels. Partial lists the channels of the page
// whose posts since the time Mattermost cut (read them with mattermost.post.list); the page then says service_cap.
type AccountPostPage struct {
	Items   []Post   `json:"items"`
	Partial []string `json:"partial,omitempty" doc:"Channels of this page whose posts since the time Mattermost cut at its own limit (1,000): read them with mattermost.post.list."`
	Next    string   `json:"next,omitempty"`
	kit.PageState
}

// maxAccountPosts is how many posts since the time Mattermost answers a channel at most (its since listing's
// limit); a channel with that many is named in partial.
const maxAccountPosts = 1000

// AccountPostList lists the account's channels across all its teams (GET /users/me/channels: direct and group
// messages, which belong to no team, and every team's channels), keeps those the input names whose last post is not
// older than since, and reads each one's posts since that time (GET /channels/{channel_id}/posts?since): one
// request per channel, the channels with the newest activity first, limit channels a page (default 10, at most 32).
// It is the read op of the account-wide watch kinds (mattermost.post.dm_created, mattermost.post.mention_created).
// Archived channels and deleted posts are left out.
var AccountPostList = kit.Op[AccountPostsIn, AccountPostPage]{
	ID: "mattermost.account.post.list", Version: 1, Title: "List recent posts across my channels",
	Summary: "Read recent Mattermost posts of {connection} since {since}",
	Run: func(ctx kit.Ctx, in AccountPostsIn) (AccountPostPage, error) {
		since, err := strconv.ParseInt(in.Since, 10, 64)
		if err != nil || since < 0 {
			return AccountPostPage{}, invalid("since is Unix milliseconds")
		}
		which := cmp.Or(in.Channels, AccountDirect)
		if which != AccountDirect && which != AccountAll {
			return AccountPostPage{}, invalid("channels is direct or all")
		}
		off := 0
		if in.Cursor != "" {
			n, err := strconv.Atoi(in.Cursor)
			if err != nil || n < 1 || n > 1_000_000 {
				return AccountPostPage{}, kit.ErrCursorInvalid
			}
			off = n
		}
		var raw []mmChannel
		if err := do(ctx, ctx.Request("GET", "/users/me/channels"), &raw); err != nil {
			return AccountPostPage{}, err
		}
		chans := make([]mmChannel, 0, len(raw))
		for _, c := range raw {
			direct := c.Type == "D" || c.Type == "G"
			if c.DeleteAt == 0 && c.LastPostAt >= since && (direct || which == AccountAll) {
				chans = append(chans, c)
			}
		}
		slices.SortFunc(chans, func(a, b mmChannel) int {
			return cmp.Or(cmp.Compare(b.LastPostAt, a.LastPostAt), cmp.Compare(a.ID, b.ID))
		})
		per := kit.Limit(in.Limit, 10, 32)
		start := min(off, len(chans))
		end := min(start+per, len(chans))
		page := AccountPostPage{Items: []Post{}, Complete: true}
		for _, c := range chans[start:end] {
			if !ValidID(c.ID) {
				page.WithholdUncounted() // a channel without a usable id: its posts can't be read or named
				continue
			}
			var l mmPostList
			req := ctx.Request("GET", "/channels/{channel_id}/posts", kit.Path(c.ID), kit.Query("since", since))
			if err := do(ctx, req, &l); err != nil {
				return AccountPostPage{}, err
			}
			posts, withheld := inOrder(l, c.ID)
			page.Items = append(page.Items, posts...)
			for range withheld {
				page.Withhold()
			}
			if len(l.Order) >= maxAccountPosts {
				page.Partial = append(page.Partial, c.ID)
				page.Short(kit.IncompleteServiceCap) // Mattermost answers no more of the channel since the time
			}
		}
		if end < len(chans) {
			page.Next, page.Complete = strconv.Itoa(end), false
		}
		return page, nil
	},
}
