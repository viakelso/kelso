package slack

import (
	"regexp"

	"viakelso.com/kelso/connectors/kit"
)

// slackUser is a user object as the Web API returns it.
type slackUser struct {
	ID       string `json:"id"`
	TeamID   string `json:"team_id"`
	Name     string `json:"name"`
	RealName string `json:"real_name"`
	Deleted  bool   `json:"deleted"`
	IsBot    bool   `json:"is_bot"`
	IsAdmin  bool   `json:"is_admin"`
	IsOwner  bool   `json:"is_owner"`
	TZ       string `json:"tz"`
	Updated  int64  `json:"updated"`
	Profile  struct {
		RealName    string `json:"real_name"`
		DisplayName string `json:"display_name"`
	} `json:"profile"`
}

// User is the projection of a user. RealName and DisplayName are chosen by the user (free text authored by ID)
// and, like the handle (Name), PII.
type User struct {
	ID          string `json:"id"`
	Name        string `json:"name,omitempty"`
	RealName    string `json:"real_name,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	IsBot       bool   `json:"is_bot,omitempty"`
	Deleted     bool   `json:"deleted,omitempty"`
	IsAdmin     bool   `json:"is_admin,omitempty" kelso:"view=standard"`
	IsOwner     bool   `json:"is_owner,omitempty" kelso:"view=standard"`
	TZ          string `json:"tz,omitempty" kelso:"view=standard"`
	Updated     string `json:"updated,omitempty"`
}

// tzName is an IANA zone name as Slack reports it; anything else is dropped, so the field stays structured.
var tzName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]{0,31}(/[A-Za-z0-9_+-]{1,32}){0,3}$`)

func projectUser(u slackUser) User {
	out := User{ID: u.ID, Name: u.Name, RealName: u.Profile.RealName, DisplayName: u.Profile.DisplayName,
		IsBot: u.IsBot, Deleted: u.Deleted, IsAdmin: u.IsAdmin, IsOwner: u.IsOwner, Updated: unixTime(u.Updated)}
	if out.RealName == "" {
		out.RealName = u.RealName
	}
	if tzName.MatchString(u.TZ) {
		out.TZ = u.TZ
	}
	return out
}

// --- slack.user.list ---

// UserListIn lists the workspace's users.
type UserListIn struct {
	kit.PageInput
	kit.View
}

// UserList lists the users of the credential's workspace (users.list), deactivated ones included (deleted), with
// sealed cursors over Slack's.
var UserList = kit.Op[UserListIn, kit.Page[User]]{
	ID: "slack.user.list", Version: 1, Title: "List users", Summary: "List Slack users of {connection}",
	Run: func(ctx kit.Ctx, in UserListIn) (kit.Page[User], error) {
		var raw struct {
			envelope
			Members []slackUser `json:"members"`
		}
		req := ctx.Request("GET", "/users.list", kit.Query("limit", kit.Limit(in.Limit, 100, 200)),
			kit.QueryIf("cursor", in.Cursor))
		if err := call(ctx, req, &raw); err != nil {
			return kit.Page[User]{}, err
		}
		page := kit.Page[User]{Items: make([]User, 0, len(raw.Members)), Complete: true}
		for _, u := range raw.Members {
			page.Items = append(page.Items, projectUser(u))
		}
		if next := raw.Metadata.NextCursor; next != "" {
			page.Next, page.Complete = next, false
		}
		return page, nil
	},
}

// --- slack.user.get ---

// UserIn names a user.
type UserIn struct {
	User string `json:"user" kelso:"summary" doc:"User id: U… or W… (a user of an organisation-wide workspace)" jsonschema:"pattern=^[UW][A-Z0-9]+$,minLength=7,maxLength=24"`
	kit.View
}

// UserGet reads one user (users.info).
var UserGet = kit.Op[UserIn, User]{
	ID: "slack.user.get", Version: 1, Title: "Get a user", Summary: "Read Slack user {user}",
	Run: func(ctx kit.Ctx, in UserIn) (User, error) {
		var raw struct {
			envelope
			User slackUser `json:"user"`
		}
		if err := call(ctx, ctx.Request("GET", "/users.info", kit.Query("user", in.User)), &raw); err != nil {
			return User{}, err
		}
		return projectUser(raw.User), nil
	},
}
