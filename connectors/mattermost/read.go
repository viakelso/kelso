package mattermost

import (
	"cmp"
	"slices"
	"strconv"

	"viakelso.com/kelso/connectors/kit"
)

// --- service shapes ---

type mmUser struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Nickname  string `json:"nickname"`
	IsBot     bool   `json:"is_bot"`
	DeleteAt  int64  `json:"delete_at"`
}

type mmTeam struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Description string `json:"description"`
	Type        string `json:"type"` // "O" open, "I" invite only
	DeleteAt    int64  `json:"delete_at"`
}

type mmChannel struct {
	ID          string `json:"id"`
	TeamID      string `json:"team_id"`
	Type        string `json:"type"` // "O" public, "P" private, "D" direct, "G" group
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Header      string `json:"header"`
	Purpose     string `json:"purpose"`
	LastPostAt  int64  `json:"last_post_at"`
	DeleteAt    int64  `json:"delete_at"`
}

// mmPost is a post as Mattermost answers it; only the fields the projection needs.
type mmPost struct {
	ID         string   `json:"id"`
	CreateAt   int64    `json:"create_at"`
	UpdateAt   int64    `json:"update_at"`
	EditAt     int64    `json:"edit_at"`
	DeleteAt   int64    `json:"delete_at"`
	IsPinned   bool     `json:"is_pinned"`
	UserID     string   `json:"user_id"`
	ChannelID  string   `json:"channel_id"`
	RootID     string   `json:"root_id"`
	Message    string   `json:"message"`
	Type       string   `json:"type"`
	ReplyCount int64    `json:"reply_count"`
	FileIDs    []string `json:"file_ids"`
	// OriginalID is set on the copy Mattermost keeps of a post's text before an edit: the post edited.
	OriginalID string `json:"original_id"`
	Metadata   struct {
		Reactions []mmReaction `json:"reactions"`
	} `json:"metadata"`
}

// mmPostList is Mattermost's list of posts: the ids in order (newest first) and the posts by id.
type mmPostList struct {
	Order []string          `json:"order"`
	Posts map[string]mmPost `json:"posts"`
}

// --- projections ---

// User is the account a token belongs to: a person, or a bot account.
type User struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	FirstName string `json:"first_name,omitempty"`
	LastName  string `json:"last_name,omitempty"`
	Nickname  string `json:"nickname,omitempty"`
	Bot       bool   `json:"bot,omitempty"`
	// Deactivated is set for a user an admin deactivated (Mattermost's delete_at); their posts and ids remain.
	Deactivated bool `json:"deactivated,omitempty"`
}

// Team is the projection of a team.
type Team struct {
	ID          string `json:"id"`
	Name        string `json:"name"` // the URL name; it changes when an admin renames the team
	DisplayName string `json:"display_name"`
	// Type is "open" (anyone on the server may join) or "invite" (by invitation only).
	Type        string `json:"type,omitempty"`
	Description string `json:"description,omitempty" kelso:"view=standard"`
}

// Channel types as the projection names them.
const (
	ChannelPublic  = "public"
	ChannelPrivate = "private"
	ChannelDirect  = "direct"
	ChannelGroup   = "group"
)

// Channel is the projection of a channel.
type Channel struct {
	ID string `json:"id"`
	// TeamID is the channel's team; empty for direct and group messages, which belong to no team.
	TeamID      string `json:"team_id,omitempty"`
	Type        string `json:"type"` // ChannelPublic, ChannelPrivate, ChannelDirect or ChannelGroup
	Name        string `json:"name"` // the URL name; for a direct message the two user ids joined by "__"
	DisplayName string `json:"display_name,omitempty"`
	Archived    bool   `json:"archived,omitempty"`
	Header      string `json:"header,omitempty" kelso:"view=standard"`
	Purpose     string `json:"purpose,omitempty" kelso:"view=standard"`
	LastPostAt  string `json:"last_post_at,omitempty" kelso:"view=full"`
}

// Post is the projection of a post. Message attachments, files and props are not projected.
type Post struct {
	ID        string `json:"id"` // unique on the server; the item identity
	ChannelID string `json:"channel_id"`
	UserID    string `json:"user_id"`
	// RootID is the thread's root post for a reply; empty for a post that starts no thread or is the root.
	RootID  string `json:"root_id,omitempty"`
	Message string `json:"message"`
	// Type is empty for a message someone wrote, and Mattermost's system type ("system_join_channel",
	// "system_header_change", …) for a post the server wrote for a change; its message still quotes what people
	// typed, so it is free text like any message.
	Type       string `json:"type,omitempty"`
	CreatedAt  string `json:"created_at"`
	EditedAt   string `json:"edited_at,omitempty"`
	Pinned     bool   `json:"pinned,omitempty" kelso:"view=standard"`
	ReplyCount int64  `json:"reply_count,omitempty" kelso:"view=standard"`
	UpdatedAt  string `json:"updated_at,omitempty"`
	// Files are the post's attachments as references to mattermost.file.download with the post's channel. An id that is
	// not a Mattermost id projects none, and truncated names files.
	Files     []kit.FileRef `json:"files,omitempty"`
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

func projectUser(u mmUser) User {
	return User{ID: u.ID, Username: u.Username, FirstName: u.FirstName, LastName: u.LastName, Nickname: u.Nickname, Bot: u.IsBot,
		Deactivated: u.DeleteAt > 0}
}

func projectTeam(t mmTeam) Team {
	return Team{ID: t.ID, Name: t.Name, DisplayName: t.DisplayName, Description: t.Description,
		Type: map[string]string{"O": "open", "I": "invite"}[t.Type]}
}

func projectChannel(c mmChannel) Channel {
	return Channel{ID: c.ID, TeamID: c.TeamID, Name: c.Name, DisplayName: c.DisplayName, Archived: c.DeleteAt > 0,
		Header: c.Header, Purpose: c.Purpose, LastPostAt: millis(c.LastPostAt),
		Type: map[string]string{"O": ChannelPublic, "P": ChannelPrivate, "D": ChannelDirect, "G": ChannelGroup}[c.Type]}
}

func projectPost(p mmPost) Post {
	out := Post{ID: p.ID, ChannelID: p.ChannelID, UserID: p.UserID, RootID: p.RootID, Message: p.Message, Type: p.Type,
		CreatedAt: millis(p.CreateAt), EditedAt: millis(p.EditAt), Pinned: p.IsPinned, ReplyCount: p.ReplyCount,
		UpdatedAt: millis(p.UpdateAt)}
	var files int
	out.Files, files = postFiles(p)
	if len(out.Files) < files {
		out.Truncated.Cut("files", files) // an id that is not a Mattermost id, or a post without a usable channel
	}
	return out
}

// --- mattermost.user.get ---

// UserIn is the input of mattermost.user.get.
type UserIn struct{}

// UserGet reads the token's account. Its request is the manifest's account probe.
var UserGet = kit.Op[UserIn, User]{
	ID: "mattermost.user.get", Version: 1, Title: "Get the authenticated user",
	Summary: "Read the Mattermost account of {connection}",
	Run: func(ctx kit.Ctx, _ UserIn) (User, error) {
		var u mmUser
		if err := do(ctx, ctx.Request("GET", "/users/me"), &u); err != nil {
			return User{}, err
		}
		return projectUser(u), nil
	},
}

// --- mattermost.user.list ---

// UserListIn names the users to read.
type UserListIn struct {
	IDs []string `json:"ids" kelso:"summary" doc:"User ids (26 characters each, as posts, channels and reactions name them), at most the connection's max_items; a repeated id is read once" jsonschema:"minItems=1,pattern=^[a-z0-9]{26}$"`
	kit.View
}

// UserPage is the users of the ids, in the server's order. Missing names the ids the server answered no user for
// (no such user, or one the account may not see); a deactivated user is listed, with deactivated set. It has no
// pages: one request reads every id.
type UserPage struct {
	Items   []User   `json:"items"`
	Missing []string `json:"missing,omitempty" doc:"The ids the server answered no user for: no such user, or one the account may not see."`
}

// UserList reads users by id (POST /users/ids, a POST that only reads), so a caller can show names for the user
// ids posts, channels and reactions carry. It is not mattermost.user.get, which reads the token's own account: a
// rule that allows that read never reaches other users.
var UserList = kit.Op[UserListIn, UserPage]{
	ID: "mattermost.user.list", Version: 1, Title: "Get users by id",
	Summary: "Read Mattermost users {ids}",
	Run: func(ctx kit.Ctx, in UserListIn) (UserPage, error) {
		if err := kit.CheckCount(ctx.Connection(), cfgMaxItems, defaultMaxItems, "ids", len(in.IDs)); err != nil {
			return UserPage{}, err
		}
		var ids []string
		for _, id := range in.IDs {
			if !ValidID(id) {
				return UserPage{}, invalid("ids are 26-character user ids")
			}
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 {
			return UserPage{}, invalid("ids names at least one user")
		}
		var raw []mmUser
		if err := do(ctx, ctx.Request("POST", "/users/ids", kit.JSON(ids)), &raw); err != nil {
			return UserPage{}, err
		}
		page := UserPage{Items: make([]User, 0, len(raw))}
		seen := map[string]bool{}
		for _, u := range raw {
			if !slices.Contains(ids, u.ID) || seen[u.ID] {
				continue // only the users asked for, once each
			}
			seen[u.ID] = true
			page.Items = append(page.Items, projectUser(u))
		}
		for _, id := range ids {
			if !seen[id] {
				page.Missing = append(page.Missing, id)
			}
		}
		return page, nil
	},
}

// --- mattermost.team.list ---

// TeamListIn lists the account's teams.
type TeamListIn struct {
	kit.PageInput
	kit.View
}

// TeamList lists the teams the account is a member of. Mattermost answers them in one list, which the op pages.
var TeamList = kit.Op[TeamListIn, kit.Page[Team]]{
	ID: "mattermost.team.list", Version: 1, Title: "List my teams", Summary: "List the Mattermost teams of {connection}",
	Run: func(ctx kit.Ctx, in TeamListIn) (kit.Page[Team], error) {
		var raw []mmTeam
		if err := do(ctx, ctx.Request("GET", "/users/me/teams"), &raw); err != nil {
			return kit.Page[Team]{}, err
		}
		items := make([]*Team, 0, len(raw))
		for _, t := range raw {
			switch {
			case !ValidID(t.ID):
				items = append(items, nil) // no usable id: withheld on its page
			case t.DeleteAt == 0:
				tm := projectTeam(t)
				items = append(items, &tm)
			}
		}
		return pageOf(items, in.PageInput)
	},
}

// --- channels ---

// ChannelListIn lists the account's channels of a team.
type ChannelListIn struct {
	kit.PageInput
	TeamID string `json:"team_id" kelso:"summary,target" doc:"The team's 26-character id (mattermost.team.list shows it); names are not resolved." jsonschema:"pattern=^[a-z0-9]{26}$"`
	kit.View
}

// ChannelList lists the channels of a team the account is a member of, direct and group messages included (they
// belong to no team and come with every team). Archived channels are left out. Mattermost answers them in one list,
// which the op pages.
var ChannelList = kit.Op[ChannelListIn, kit.Page[Channel]]{
	ID: "mattermost.channel.list", Version: 1, Title: "List my channels of a team",
	Summary: "List my channels of Mattermost team {team_id}", Targets: teamTargets,
	Run: func(ctx kit.Ctx, in ChannelListIn) (kit.Page[Channel], error) {
		var raw []mmChannel
		if err := do(ctx, ctx.Request("GET", "/users/me/teams/{team_id}/channels", kit.Path(in.TeamID)), &raw); err != nil {
			return kit.Page[Channel]{}, err
		}
		items := make([]*Channel, 0, len(raw))
		for _, c := range raw {
			switch {
			case !ValidID(c.ID) || c.TeamID != in.TeamID && c.TeamID != "":
				items = append(items, nil) // no usable id, or of another team: withheld on its page
			case c.DeleteAt == 0:
				ch := projectChannel(c)
				items = append(items, &ch)
			}
		}
		return pageOf(items, in.PageInput)
	},
}

// pageOf pages a list Mattermost answers whole: the cursor is the offset of the page's first item (default limit 100,
// at most 200). The list is read again for each page, so a change between pages can shift it by an item. A nil item
// is one the op leaves out: withheld on the page it falls on.
func pageOf[T any](items []*T, in kit.PageInput) (kit.Page[T], error) {
	off := 0
	if in.Cursor != "" {
		n, err := strconv.Atoi(in.Cursor)
		if err != nil || n < 1 || n > 1_000_000 {
			return kit.Page[T]{}, kit.ErrCursorInvalid
		}
		off = n
	}
	per := kit.Limit(in.Limit, 100, maxPerPage)
	start := min(off, len(items))
	end := min(start+per, len(items))
	out := kit.Page[T]{Items: make([]T, 0, end-start), Complete: true}
	for _, it := range items[start:end] {
		if it == nil {
			out.Withhold()
			continue
		}
		out.Items = append(out.Items, *it)
	}
	if end < len(items) {
		out.Next = strconv.Itoa(end)
	}
	return out, nil
}

// ChannelRef names a channel by its id: a route placeholder or body member, the policy target and the manifest's
// partition field.
type ChannelRef struct {
	ChannelID string `json:"channel_id" kelso:"summary,target" doc:"The channel's 26-character id (mattermost.channel.list shows it); names are not resolved." jsonschema:"pattern=^[a-z0-9]{26}$"`
}

// ChannelGetIn reads one channel.
type ChannelGetIn struct {
	ChannelRef
	kit.View
}

// ChannelGet reads a channel the account can see.
var ChannelGet = kit.Op[ChannelGetIn, Channel]{
	ID: "mattermost.channel.get", Version: 1, Title: "Get a channel", Summary: "Read Mattermost channel {channel_id}",
	Targets: channelTargets,
	Run: func(ctx kit.Ctx, in ChannelGetIn) (Channel, error) {
		var c mmChannel
		if err := do(ctx, ctx.Request("GET", "/channels/{channel_id}", kit.Path(in.ChannelID)), &c); err != nil {
			return Channel{}, err
		}
		if c.ID != in.ChannelID {
			return Channel{}, notFound("Mattermost answered another channel")
		}
		return projectChannel(c), nil
	},
}

// --- posts ---

// maxPerPage is Mattermost's largest page of posts.
const maxPerPage = 200

// PostListIn lists a channel's posts.
type PostListIn struct {
	kit.PageInput
	ChannelRef
	kit.View
}

// PostList lists a channel's posts, newest first, thread replies included. Deleted posts are left out. It is the
// read op of the mattermost.post.created watch kind.
var PostList = kit.Op[PostListIn, kit.Page[Post]]{
	ID: "mattermost.post.list", Version: 1, Title: "List a channel's posts",
	Summary: "List posts in Mattermost channel {channel_id}", Targets: channelTargets,
	Run: func(ctx kit.Ctx, in PostListIn) (kit.Page[Post], error) {
		per := kit.Limit(in.Limit, 30, maxPerPage)
		page := 0
		if in.Cursor != "" {
			n, err := strconv.Atoi(in.Cursor)
			if err != nil || n < 1 || n > 1_000_000 {
				return kit.Page[Post]{}, kit.ErrCursorInvalid
			}
			page = n
		}
		var raw mmPostList
		req := ctx.Request("GET", "/channels/{channel_id}/posts", kit.Path(in.ChannelID),
			kit.Query("page", page), kit.Query("per_page", per))
		if err := do(ctx, req, &raw); err != nil {
			return kit.Page[Post]{}, err
		}
		out := kit.Page[Post]{Complete: true}
		var withheld int
		out.Items, withheld = inOrder(raw, in.ChannelID)
		for range withheld {
			out.Withhold()
		}
		if len(raw.Order) >= per {
			out.Next = strconv.Itoa(page + 1)
		}
		return out, nil
	},
}

// inOrder returns the posts of a list in its order (newest first), leaving out repeated ids and deleted posts (gone,
// nothing to withhold), and ids without a post or of another channel than channel, which it counts in withheld.
func inOrder(l mmPostList, channel string) (out []Post, withheld int) {
	out = make([]Post, 0, len(l.Order))
	seen := map[string]bool{}
	for _, id := range l.Order {
		if seen[id] {
			continue
		}
		seen[id] = true
		p, ok := l.Posts[id]
		switch {
		case ok && p.DeleteAt != 0 && p.ID == id:
			continue
		case !ok || p.ID != id || !ValidID(id) || p.ChannelID != channel:
			withheld++
			continue
		}
		out = append(out, projectPost(p))
	}
	return out, withheld
}

// PostRef names a post and its channel.
type PostRef struct {
	ChannelRef
	PostID string `json:"post_id" kelso:"summary,target" doc:"The post's 26-character id. A post of another channel than channel_id is not found." jsonschema:"pattern=^[a-z0-9]{26}$"`
}

// PostGetIn reads one post.
type PostGetIn struct {
	PostRef
	kit.View
}

// getPost reads a post and checks that it is a live post of the named channel; any other answer is not_found.
func getPost(ctx kit.Ctx, r PostRef) (mmPost, error) {
	var p mmPost
	if err := do(ctx, ctx.Request("GET", "/posts/{post_id}", kit.Path(r.PostID)), &p); err != nil {
		return mmPost{}, err
	}
	if p.ID != r.PostID || p.ChannelID != r.ChannelID || p.DeleteAt != 0 {
		return mmPost{}, notFound("no such post in this channel")
	}
	return p, nil
}

// PostGet reads one post of a channel.
var PostGet = kit.Op[PostGetIn, Post]{
	ID: "mattermost.post.get", Version: 1, Title: "Get a post",
	Summary: "Read post {post_id} in Mattermost channel {channel_id}", Targets: postTargets,
	Run: func(ctx kit.Ctx, in PostGetIn) (Post, error) {
		p, err := getPost(ctx, in.PostRef)
		if err != nil {
			return Post{}, err
		}
		return projectPost(p), nil
	},
}

// ThreadGetIn reads a thread.
type ThreadGetIn struct {
	PostRef
	kit.View
}

// Thread is a thread: its root post's id and its posts, oldest first.
type Thread struct {
	RootID    string        `json:"root_id"`
	Items     []Post        `json:"items"`
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// ThreadGet reads the thread a post belongs to: the root post and every reply, oldest first. Any post of the
// thread names it; every post must be of the named channel.
var ThreadGet = kit.Op[ThreadGetIn, Thread]{
	ID: "mattermost.thread.get", Version: 1, Title: "Get a thread",
	Summary: "Read the thread of post {post_id} in Mattermost channel {channel_id}", Targets: postTargets,
	Run: func(ctx kit.Ctx, in ThreadGetIn) (Thread, error) {
		var raw mmPostList
		if err := do(ctx, ctx.Request("GET", "/posts/{post_id}/thread", kit.Path(in.PostID)), &raw); err != nil {
			return Thread{}, err
		}
		named, ok := raw.Posts[in.PostID]
		if !ok || named.ChannelID != in.ChannelID {
			return Thread{}, notFound("no such post in this channel")
		}
		for _, p := range raw.Posts {
			if p.ChannelID != in.ChannelID {
				return Thread{}, notFound("Mattermost answered a thread of another channel")
			}
		}
		root := named.RootID
		if root == "" {
			root = named.ID
		}
		items, withheld := inOrder(raw, in.ChannelID) // every post is of the channel (checked above)
		slices.SortStableFunc(items, func(a, b Post) int {
			return cmp.Or(cmp.Compare(createdOf(raw, a.ID), createdOf(raw, b.ID)), cmp.Compare(a.ID, b.ID))
		})
		out := Thread{RootID: root, Items: items}
		if withheld > 0 {
			out.Truncated.Cut("items", len(items)+withheld) // an id without a post, or one that can't be named
		}
		return out, nil
	},
}

func createdOf(l mmPostList, id string) int64 { return l.Posts[id].CreateAt }
