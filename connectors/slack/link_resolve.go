package slack

import (
	"net/url"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// A pasted link (1.34.0; 39 Finding a place): slack.link.resolve takes the conversation and the message from the text of a
// Slack address. The address is never requested. Of the link, Slack gets only the conversation's id, and only once the link
// is known to be of the connection's own workspace.

// What a link points to.
const (
	linkChannel = "channel"
	linkMessage = "message"
	linkReply   = "reply"
	linkOther   = "other"
)

// LinkIn is a link somebody pasted. What often comes with one is left off (kit.PastedLink, kit.CutLinkEnd).
type LinkIn struct {
	Link string `json:"link" kelso:"free_text" doc:"A Slack link (URL) to a conversation or a message, beginning with https://: as Copy link gives it (https://<workspace>.slack.com/archives/…), or the address in the browser (https://app.slack.com/client/…). Links to files, canvases and profiles aren't taken. It is not opened." jsonschema:"maxLength=2048,pattern=^\\s*<?https://[A-Za-z0-9.-]+[.]slack[.]com/(archives/[CGD][A-Z0-9]{6}[A-Z0-9]*|client/[TE][A-Z0-9]+/[CGD][A-Z0-9]{6}[A-Z0-9]*)([/?#|].*)?[.)\\]>]*\\s*$"`
}

// Link is the conversation a link names, read from Slack, and the message in it, taken from the link and not read.
type Link struct {
	Channel     string `json:"channel"`
	Name        string `json:"name,omitempty"`    // chosen by its creator: free text
	Creator     string `json:"creator,omitempty"` // the name's author
	ChannelKind string `json:"channel_kind"`      // public, private, dm or group_dm
	User        string `json:"user,omitempty"`    // the other person of a DM
	IsMember    bool   `json:"is_member"`
	Kind        string `json:"kind" doc:"What the link points to, as its text says: channel, message, reply (in a thread), or other: something else in the conversation that isn't told here. Only the conversation was read, so the message may not exist." jsonschema:"enum=channel|message|reply|other"`
	TS          string `json:"ts,omitempty" doc:"The message's or the reply's ts. Read a message and its replies with slack.thread.get (channel, and ts: the thread_ts here if there is one, else this)."`
	ThreadTS    string `json:"thread_ts,omitempty" doc:"The thread that the link names with the message: the ts of its first message."`
}

// linkTarget is what the text of a link says. It names its workspace by address or by id.
type linkTarget struct {
	url, team     string
	channel, kind string
	ts, threadTS  string
	unfit         string // why the link is refused, "" if it isn't
}

// Why a link is refused, in words for whoever pasted it.
const (
	linkContradicts = "the parts of the link don't fit together"
	linkNoChannel   = "the link names no conversation id"
	linkNoMessage   = "the link names no message: one ends in p and the digits of the message's time"
	linkOtherTeam   = "the link is of another Slack workspace than this connection"
	linkUnknownTeam = "kelso can't tell whether this link is of this connection's workspace; give the conversation's id (C…) from it to slack.channel.get"
	linkBadPath     = "the link's path has empty parts, dots or characters that a browser changes before it opens the link; give the address that the browser shows"
)

// parseLink reads a link that LinkIn's pattern let through.
func parseLink(link string) linkTarget {
	link = kit.CutLinkEnd(kit.PastedLink(link)) // no id and no time ends in what that leaves off
	_, path, _ := strings.Cut(link, ".slack.com/")
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if kit.LinkPathMoves(path) {
		// The conversation is named all the same: the rules see what the refusal is about.
		if s := strings.Split(path, "/"); s[0] == "client" {
			path = s[2]
		} else {
			path = s[1]
		}
		return linkTarget{channel: path, unfit: linkBadPath}
	}
	u, err := url.Parse(link)
	if err != nil {
		return linkTarget{unfit: linkContradicts}
	}
	seg := append(strings.Split(strings.Trim(u.EscapedPath(), "/"), "/"), "", "", "")
	t := linkTarget{kind: linkOther}
	if seg[0] == "client" {
		t.team, t.channel, seg = seg[1], seg[2], seg[3:]
	} else {
		t.url, t.channel, seg = workspaceURL("https://"+u.Host+"/"), seg[1], seg[2:]
	}
	if !channelID.MatchString(t.channel) {
		t.unfit = linkNoChannel
		return t
	}
	switch seg[0] {
	case "":
		t.kind = linkChannel
	case "thread":
		// the browser's address of an open thread: its conversation and its first message
		c, ts, _ := strings.Cut(seg[1], "-")
		if messageTS.MatchString(ts) {
			t.kind, t.ts = linkMessage, ts
			if c != t.channel {
				t.unfit = linkContradicts
			}
		}
	default:
		digits, ok := strings.CutPrefix(seg[0], "p")
		if n := len(digits) - 6; ok && n > 0 && messageTS.MatchString(digits[:n]+"."+digits[n:]) {
			t.kind, t.ts = linkMessage, digits[:n]+"."+digits[n:]
		} else if ok && digits != "" && digits[0] >= '0' && digits[0] <= '9' {
			t.unfit = linkNoMessage
		}
	}
	q := u.Query()
	if t.kind != linkMessage || !q.Has("thread_ts") {
		return t
	}
	t.threadTS = q.Get("thread_ts")
	if t.threadTS != t.ts {
		t.kind = linkReply
	}
	if !messageTS.MatchString(t.threadTS) || !tsNotAfter(t.threadTS, t.ts) || q.Has("cid") && q.Get("cid") != t.channel {
		t.unfit = linkContradicts
	}
	return t
}

// ours fails unless the link is of the connection's workspace. An address is compared with the one auth.test gives, since
// the connection knows its workspace by id only; the request carries nothing of the link. An organisation's address or id
// stands for all its workspaces, so it tells neither that the link is of this one nor that it isn't.
func (t linkTarget) ours(ctx kit.Ctx) error {
	if t.team == "" && (t.url == "" || t.url == browserURL) {
		return invalidArg(linkUnknownTeam)
	}
	team, _, _ := strings.Cut(ctx.Connection().Account, ":")
	var own string
	if t.team == "" || team == "" {
		auth, err := AuthGet.Run(ctx, AuthIn{})
		if err != nil {
			return err
		}
		team, own = auth.TeamID, auth.URL
	}
	link, mine, unknown := t.team, team, strings.HasPrefix(t.team, "E") || strings.HasPrefix(team, "E")
	if t.team == "" {
		link, mine, unknown = t.url, own, own == "" || orgURL(t.url) || orgURL(own)
	}
	switch {
	case link == mine:
		return nil
	case unknown:
		return invalidArg(linkUnknownTeam)
	}
	return invalidArg(linkOtherTeam)
}

// browserURL is where Slack runs in the browser, for every workspace.
const browserURL = "https://app.slack.com/"

// orgURL reports whether u, as workspaceURL gives it, is an Enterprise Grid organisation's.
func orgURL(u string) bool { return strings.HasSuffix(u, ".enterprise.slack.com/") }

// LinkResolve says which conversation a link names and what in it. The rules see the conversation as they do for
// slack.channel.get, which the manifest declares as covered.
var LinkResolve = kit.Op[LinkIn, Link]{
	ID: "slack.link.resolve", Version: 1, Title: "Find what a link (URL) points to",
	Summary: "Find what a link into {channel} points to",
	Targets: channelTargets, RuleFields: func(in LinkIn) map[string][]string {
		return map[string][]string{"channel": {parseLink(in.Link).channel}}
	},
	Run: func(ctx kit.Ctx, in LinkIn) (Link, error) {
		t := parseLink(in.Link)
		if t.unfit != "" {
			return Link{}, invalidArg(t.unfit)
		}
		if err := t.ours(ctx); err != nil {
			return Link{}, err
		}
		c, err := ChannelGet.Run(ctx, ChannelIn{Channel: t.channel})
		if err != nil {
			return Link{}, err
		}
		return Link{Channel: c.ID, Name: c.Name, Creator: c.Creator, ChannelKind: c.Kind, User: c.User, IsMember: c.IsMember,
			Kind: t.kind, TS: t.ts, ThreadTS: t.threadTS}, nil
	},
}
