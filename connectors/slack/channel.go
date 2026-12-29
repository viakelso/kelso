package slack

import (
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// slackChannel is a conversation object as the Web API returns it.
type slackChannel struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	IsChannel  bool      `json:"is_channel"`
	IsGroup    bool      `json:"is_group"`
	IsIM       bool      `json:"is_im"`
	IsMPIM     bool      `json:"is_mpim"`
	IsPrivate  bool      `json:"is_private"`
	IsMember   bool      `json:"is_member"`
	IsArchived bool      `json:"is_archived"`
	User       string    `json:"user"`    // the other person of a DM
	Creator    string    `json:"creator"` // who created (and named) the channel
	Created    int64     `json:"created"`
	NumMembers int       `json:"num_members"`
	Topic      slackText `json:"topic"`
	Purpose    slackText `json:"purpose"`
}

// slackText is a channel topic or purpose.
type slackText struct {
	Value   string `json:"value"`
	Creator string `json:"creator"`
}

// Channel is the projection of a conversation.
type Channel struct {
	ID         string `json:"id"`
	Name       string `json:"name,omitempty"`    // chosen by its creator: free text
	Creator    string `json:"creator,omitempty"` // the name's author
	Kind       string `json:"kind"`              // public, private, dm or group_dm
	IsMember   bool   `json:"is_member"`         // the credential's account is a member
	IsArchived bool   `json:"is_archived,omitempty"`
	User       string `json:"user,omitempty"` // the other person of a DM
	Topic      string `json:"topic,omitempty" kelso:"view=standard"`
	TopicBy    string `json:"topic_by,omitempty" kelso:"view=standard"`
	Purpose    string `json:"purpose,omitempty" kelso:"view=standard"`
	PurposeBy  string `json:"purpose_by,omitempty" kelso:"view=standard"`
	Members    int    `json:"members,omitempty" kelso:"view=full"`
	Created    string `json:"created,omitempty" kelso:"view=full"`
}

func kindOf(c slackChannel) string {
	switch {
	case c.IsIM:
		return "dm"
	case c.IsMPIM:
		return "group_dm"
	case c.IsPrivate || c.IsGroup:
		return "private"
	default:
		return "public"
	}
}

func projectChannel(c slackChannel) Channel {
	out := Channel{ID: c.ID, Kind: kindOf(c), IsMember: c.IsMember || c.IsIM, IsArchived: c.IsArchived,
		Topic: c.Topic.Value, Purpose: c.Purpose.Value, Members: c.NumMembers, Created: unixTime(c.Created)}
	if out.Kind == "dm" {
		out.User = c.User
	} else {
		out.Name, out.Creator = c.Name, c.Creator
	}
	if out.Topic != "" {
		out.TopicBy = c.Topic.Creator
	}
	if out.Purpose != "" {
		out.PurposeBy = c.Purpose.Creator
	}
	return out
}

// --- slack.channel.list ---

// ChannelListIn lists channels.
type ChannelListIn struct {
	kit.PageInput
	Types           []string `json:"types,omitempty" kelso:"summary" doc:"Channel kinds to list: public, private (default both)" jsonschema:"enum=public|private,minItems=1,maxItems=2"`
	IncludeArchived bool     `json:"include_archived,omitempty" kelso:"summary" doc:"Also list archived channels"`
	kit.View
}

// slackTypes maps the input kinds to Slack's conversation types.
var slackTypes = map[string]string{"public": "public_channel", "private": "private_channel"}

func typesQuery(kinds []string) string {
	if len(kinds) == 0 {
		kinds = []string{"public", "private"}
	}
	seen := map[string]bool{}
	var out []string
	for _, k := range kinds {
		if t := slackTypes[k]; t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return strings.Join(out, ",")
}

// ChannelList lists the public and private channels the credential can see, with sealed cursors over Slack's.
var ChannelList = kit.Op[ChannelListIn, kit.Page[Channel]]{
	ID: "slack.channel.list", Version: 1, Title: "List channels", Summary: "List Slack channels of {connection}",
	Run: func(ctx kit.Ctx, in ChannelListIn) (kit.Page[Channel], error) {
		var raw struct {
			envelope
			Channels []slackChannel `json:"channels"`
		}
		req := ctx.Request("GET", "/conversations.list", kit.Query("types", typesQuery(in.Types)),
			kit.Query("exclude_archived", !in.IncludeArchived), kit.Query("limit", kit.Limit(in.Limit, 100, 200)),
			kit.QueryIf("cursor", in.Cursor))
		if err := call(ctx, req, &raw); err != nil {
			return kit.Page[Channel]{}, err
		}
		page := kit.Page[Channel]{Items: make([]Channel, 0, len(raw.Channels)), Complete: true}
		for _, c := range raw.Channels {
			page.Items = append(page.Items, projectChannel(c))
		}
		if next := raw.Metadata.NextCursor; next != "" {
			page.Next, page.Complete = next, false
		}
		return page, nil
	},
}

// --- slack.channel.get ---

// ChannelIn names a conversation.
type ChannelIn struct {
	Channel string `json:"channel" kelso:"summary,target" doc:"Conversation id: C… or G… (channel, public or private) or D… (direct message)" jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
	kit.View
}

// ChannelGet reads one conversation.
var ChannelGet = kit.Op[ChannelIn, Channel]{
	ID: "slack.channel.get", Version: 1, Title: "Get a channel", Summary: "Read Slack channel {channel}",
	Targets: channelTargets,
	Run: func(ctx kit.Ctx, in ChannelIn) (Channel, error) {
		var raw struct {
			envelope
			Channel slackChannel `json:"channel"`
		}
		if err := call(ctx, ctx.Request("GET", "/conversations.info", kit.Query("channel", in.Channel)), &raw); err != nil {
			return Channel{}, err
		}
		return projectChannel(raw.Channel), nil
	},
}
