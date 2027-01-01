package slack

import (
	"net/url"
	"regexp"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// The ops of a user's view of Slack: who the account is, search, the account's
// reactions (its captures), removing a reaction, marking a conversation read, the account's direct conversations
// and one thread. They are meant for a user token (xoxp-, the oauth_user variant or a pasted user token); a bot
// token lacks search:read and reactions:read, and Slack answers not_allowed_token_type or missing_scope
// (source_forbidden).

// ChannelMessage is a message with the conversation it is in, for reads that span conversations. Permalink is
// set by search only: the message's link in the workspace, rebuilt from checked parts.
type ChannelMessage struct {
	Channel string `json:"channel"`
	Message
	Permalink string `json:"permalink,omitempty" kelso:"view=standard"`
}

// --- slack.auth.get ---

// AuthIn takes no arguments.
type AuthIn struct{}

// Auth is who the connection's credential is: its workspace and user (auth.test). For a bot token, user_id is the
// bot's user and bot_id is set.
type Auth struct {
	TeamID       string `json:"team_id"`
	UserID       string `json:"user_id"`
	BotID        string `json:"bot_id,omitempty"`
	EnterpriseID string `json:"enterprise_id,omitempty"`
	// URL is the workspace's address (https://<workspace>.slack.com/), for links an app builds; empty when Slack
	// sent none or one that isn't a Slack workspace address.
	URL string `json:"url,omitempty"`
}

// workspaceURL keeps auth.test's url when it is a Slack workspace address: https, a host under slack.com, no
// credentials, query or fragment. It is returned as https://host/.
func workspaceURL(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Port() != "" ||
		(u.Path != "" && u.Path != "/") {
		return ""
	}
	h := strings.ToLower(u.Hostname())
	label, ok := strings.CutSuffix(h, ".slack.com")
	if !ok || !workspaceLabel.MatchString(label) {
		return ""
	}
	return "https://" + h + "/"
}

// workspaceLabel is a workspace's subdomain (an Enterprise Grid org has one more label, as in acme.enterprise).
var workspaceLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)?$`)

// slackID is a Slack object id (team, user, bot, enterprise): an uppercase letter and alphanumerics.
var slackID = regexp.MustCompile(`^[A-Z][A-Z0-9]{2,23}$`)

func idOrEmpty(s string) string {
	if slackID.MatchString(s) {
		return s
	}
	return ""
}

// AuthGet reads the credential's workspace and user ids and the workspace's address (auth.test). The team's and
// user's names are not projected: an app needs the ids (the user id is the account's in search and reactions) and
// the address to link to messages.
var AuthGet = kit.Op[AuthIn, Auth]{
	ID: "slack.auth.get", Version: 1, Title: "Who am I", Summary: "Read who {connection} is in Slack",
	Run: func(ctx kit.Ctx, _ AuthIn) (Auth, error) {
		var raw struct {
			envelope
			TeamID       string `json:"team_id"`
			UserID       string `json:"user_id"`
			BotID        string `json:"bot_id"`
			EnterpriseID string `json:"enterprise_id"`
			URL          string `json:"url"`
		}
		if err := call(ctx, ctx.Request("GET", "/auth.test"), &raw); err != nil {
			return Auth{}, err
		}
		out := Auth{TeamID: idOrEmpty(raw.TeamID), UserID: idOrEmpty(raw.UserID), BotID: idOrEmpty(raw.BotID),
			EnterpriseID: idOrEmpty(raw.EnterpriseID), URL: workspaceURL(raw.URL)}
		if out.TeamID == "" || out.UserID == "" {
			return Auth{}, kit.ErrUpstreamBody
		}
		return out, nil
	},
}

// --- slack.search.messages ---

// SearchIn is a message search with fixed arguments: plain words, and optionally a conversation, an author and a
// mentioned user by id. Search operators are never taken from the caller: a word is letters and digits with inner
// punctuation, so "in:", "from:", "-word", quotes and wildcards can't be written; the connector builds in:, from:
// and the <@U…> mention itself from validated ids. Text or mentions is required.
type SearchIn struct {
	Text     string `json:"text,omitempty" kelso:"summary_trim=60,free_text" doc:"Words to find (all of them), separated by spaces; no search operators. Optional with mentions." jsonschema:"maxLength=200"`
	Mentions string `json:"mentions,omitempty" kelso:"summary" doc:"Only messages that mention this user (U… or W…); the account's own user_id (slack.auth.get) finds its mentions" jsonschema:"pattern=^[UW][A-Z0-9]+$,minLength=7,maxLength=24"`
	Channel  string `json:"channel,omitempty" kelso:"summary,target" doc:"Only in this conversation: C… or G… (channel, public or private) or D… (direct message)" jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
	From     string `json:"from,omitempty" kelso:"summary" doc:"Only messages by this user (U… or W…)" jsonschema:"pattern=^[UW][A-Z0-9]+$,minLength=7,maxLength=24"`
	Sort     string `json:"sort,omitempty" doc:"timestamp (newest first, the default) or score (best match first)" jsonschema:"enum=timestamp|score"`
	kit.PageInput
	kit.View
}

// SearchPage is a page of matches. Total is Slack's count of all matches. Filtered says Slack returned matches
// outside the asked conversation or author, which the connector left out (the narrowing never rests on Slack
// reading in: and from: alone): incomplete says withheld, without a count in omitted, and Total is 0, unknown, since
// Slack's count included them and a caller scoped to one conversation must not learn how many match elsewhere. A
// match without a usable conversation or ts is withheld and counted. A page with more matches after it and no
// cursor from Slack to carry says service_cap.
type SearchPage struct {
	Items    []ChannelMessage `json:"items"`
	Total    int              `json:"total"`
	Filtered bool             `json:"filtered,omitempty"`
	Next     string           `json:"next,omitempty"`
	kit.PageState
}

// searchWord is one word of a search: it starts with a letter or digit and has no operator characters (":", quotes,
// "*", "<", ">", "@", "#", "~"), so it is matched as text and never read as an operator. Modifier letters (Lm, such
// as U+A789 and U+02D0, which look like a colon) are not letters here.
var searchWord = regexp.MustCompile(`^[\p{Lu}\p{Ll}\p{Lt}\p{Lo}\p{N}][\p{Lu}\p{Ll}\p{Lt}\p{Lo}\p{N}\p{M}._',!?&/+-]{0,63}$`)

// userID is a user id (U…, or W… in an organisation-wide workspace).
var userID = regexp.MustCompile(`^[UW][A-Z0-9]{6,23}$`)

// searchQuery builds search.messages' query from fixed arguments, or reports why it can't.
func searchQuery(in SearchIn) (string, error) {
	words := strings.Fields(in.Text)
	if len(words) > 16 || len(words) == 0 && in.Mentions == "" {
		return "", invalidArg("text is 1 to 16 words, or empty with mentions")
	}
	for _, w := range words {
		if !searchWord.MatchString(w) {
			return "", invalidArg("a search word is letters and digits with inner punctuation; operators such as in:, from:, -, quotes and * are not accepted")
		}
	}
	if in.Mentions != "" {
		if !userID.MatchString(in.Mentions) {
			return "", invalidArg("mentions is a user id")
		}
		words = append(words, "<@"+in.Mentions+">")
	}
	q := strings.Join(words, " ")
	if in.Channel != "" {
		if !channelID.MatchString(in.Channel) {
			return "", invalidArg("channel is a conversation id")
		}
		q += " in:<#" + in.Channel + ">"
	}
	if in.From != "" {
		if !userID.MatchString(in.From) {
			return "", invalidArg("from is a user id")
		}
		q += " from:<@" + in.From + ">"
	}
	return q, nil
}

// mentions reports whether message text mentions user: <@U…> or <@U…|name>.
func mentions(text, user string) bool {
	return strings.Contains(text, "<@"+user+">") || strings.Contains(text, "<@"+user+"|")
}

// slackMatch is one search match.
type slackMatch struct {
	slackMessage
	Permalink string `json:"permalink"`
	Channel   struct {
		ID string `json:"id"`
	} `json:"channel"`
}

// matchLink checks a search match's permalink (https://<workspace>.slack.com/archives/<channel>/p<ts digits>, with
// thread_ts and cid for a thread reply) against the match's conversation and ts, and returns the link rebuilt from
// those parts and the thread's ts it names. The host must be a Slack workspace address (workspaceURL: a GovSlack
// link is dropped); a cid, when present, must be the conversation, and a thread_ts must not be later than the
// match's ts (a thread's parent comes first). A link that doesn't check out gives neither.
func matchLink(raw, channel, ts string) (link, threadTS string) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || u.Fragment != "" {
		return "", ""
	}
	base := workspaceURL("https://" + u.Host + "/")
	if base == "" || u.Path != "/archives/"+channel+"/p"+strings.Replace(ts, ".", "", 1) {
		return "", ""
	}
	q := u.Query()
	if cid := q.Get("cid"); q.Has("cid") && cid != channel {
		return "", ""
	}
	link = base + "archives/" + channel + "/p" + strings.Replace(ts, ".", "", 1)
	if t := q.Get("thread_ts"); messageTS.MatchString(t) {
		if !tsNotAfter(t, ts) {
			return "", ""
		}
		threadTS = t
		link += "?thread_ts=" + t + "&cid=" + channel
	}
	return link, threadTS
}

// tsNotAfter reports whether message ts a (messageTS) is at or before b: seconds compared as numbers, then the six
// fraction digits.
func tsNotAfter(a, b string) bool {
	as, af, _ := strings.Cut(a, ".")
	bs, bf, _ := strings.Cut(b, ".")
	if len(as) != len(bs) {
		return len(as) < len(bs)
	}
	return as+af <= bs+bf
}

// SearchMessages searches the messages the account can read (search.messages, a user token with search:read):
// channels it is in and channels it isn't in alike, and its direct conversations. Each match has its permalink and,
// for a thread reply or parent, thread_ts (from the permalink when Slack leaves it out), so an app tells a reply from
// a channel message. Slack's search index lags new
// messages by seconds to minutes; a watch, not a search, sees new messages. Pages are Slack's cursormark pages
// (cursor=*, then each answer's next_cursor, https://docs.slack.dev/reference/methods/search.messages), not its page
// numbers, which stop at page 100.
var SearchMessages = kit.Op[SearchIn, SearchPage]{
	ID: "slack.search.messages", Version: 1, Title: "Search messages",
	Summary: `Search Slack messages for "{text|trim:60}"`,
	Targets: channelTargets,
	Run: func(ctx kit.Ctx, in SearchIn) (SearchPage, error) {
		q, err := searchQuery(in)
		if err != nil {
			return SearchPage{}, err
		}
		cursor := "*"
		if in.Cursor != "" {
			cursor = in.Cursor
		}
		sort := in.Sort
		if sort == "" {
			sort = "timestamp"
		}
		var raw struct {
			envelope
			Messages struct {
				Total   int          `json:"total"`
				Matches []slackMatch `json:"matches"`
				Paging  struct {
					Page  int `json:"page"`
					Pages int `json:"pages"`
				} `json:"paging"`
			} `json:"messages"`
		}
		req := ctx.Request("GET", "/search.messages", kit.Query("query", q), kit.Query("sort", sort),
			kit.Query("sort_dir", "desc"), kit.Query("count", kit.Limit(in.Limit, 20, 100)),
			kit.Query("cursor", cursor), kit.Query("highlight", false))
		if err := call(ctx, req, &raw); err != nil {
			return SearchPage{}, err
		}
		out := SearchPage{Items: make([]ChannelMessage, 0, len(raw.Messages.Matches)), Total: max(raw.Messages.Total, 0),
			Complete: true}
		for _, m := range raw.Messages.Matches {
			if !channelID.MatchString(m.Channel.ID) || !messageTS.MatchString(m.TS) {
				out.Withhold() // a match without a usable conversation or ts can't be addressed
				continue
			}
			if (in.Channel != "" && m.Channel.ID != in.Channel) || (in.From != "" && m.User != in.From) ||
				(in.Mentions != "" && !mentions(m.Text, in.Mentions)) {
				// A grant for one conversation never sees another's messages, whatever Slack did; withheld without a
				// count, which would tell how many match elsewhere.
				out.Filtered = true
				out.WithholdUncounted()
				continue
			}
			cm := ChannelMessage{Channel: m.Channel.ID, Message: projectMessage(m.slackMessage)}
			var linkThread string
			cm.Permalink, linkThread = matchLink(m.Permalink, m.Channel.ID, m.TS)
			if !messageTS.MatchString(cm.ThreadTS) {
				// search.messages leaves thread_ts out of a match; a reply's permalink names its thread.
				cm.ThreadTS = linkThread
			}
			out.Items = append(out.Items, cm)
		}
		if out.Filtered {
			out.Total = 0
		}
		// More is next_cursor; a first page whose paging counts more pages but that brought no cursor can't go on
		// (Rest says service_cap, as for a cursor too long to carry).
		next := raw.Metadata.NextCursor
		p := raw.Messages.Paging
		more := next != "" || (in.Cursor == "" && p.Pages > max(p.Page, 1))
		out.Next = out.Rest(more, next)
		return out, nil
	},
}

// --- slack.reaction.list ---

// ReactionListIn lists the messages a user reacted to.
type ReactionListIn struct {
	User string `json:"user,omitempty" kelso:"summary" doc:"Whose reactions (U… or W…); the account's own when omitted" jsonschema:"pattern=^[UW][A-Z0-9]+$,minLength=7,maxLength=24"`
	kit.PageInput
	kit.View
}

// Reaction is one emoji's reactions on a message. Users are who reacted with it, as Slack lists them (it may list
// fewer than count on a busy message): the listed user's id is among them for the reactions it added.
type Reaction struct {
	Emoji string   `json:"emoji"`
	Count int      `json:"count"`
	Users []string `json:"users,omitempty"`
	// Truncated: users lists fewer than count, cut at the connection's max_items or by Slack.
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// ReactedMessage is a message a user reacted to, with its reactions.
type ReactedMessage struct {
	Channel string `json:"channel"`
	Message
	Reactions []Reaction `json:"reactions,omitempty" kelso:"view=standard"`
}

// emojiName is a reaction's name as Slack reports it: a custom emoji may be named in any script. Spaces, control
// characters and other punctuation are no part of a name, so the field stays structured.
var emojiName = regexp.MustCompile(`^[\p{L}\p{M}\p{N}_+'-]{1,100}(::skin-tone-[2-6])?$`)

// ReactionList lists the messages a user reacted to, newest reaction first (reactions.list with full, a token with
// reactions:read). Files and file comments the user reacted to are skipped: only messages are projected.
var ReactionList = kit.Op[ReactionListIn, kit.Page[ReactedMessage]]{
	ID: "slack.reaction.list", Version: 1, Title: "List reacted messages",
	Summary: "List Slack messages {connection} reacted to",
	Run: func(ctx kit.Ctx, in ReactionListIn) (kit.Page[ReactedMessage], error) {
		var raw struct {
			envelope
			Items []struct {
				Type    string `json:"type"`
				Channel string `json:"channel"`
				Message struct {
					slackMessage
					Reactions []struct {
						Name  string   `json:"name"`
						Count int      `json:"count"`
						Users []string `json:"users"`
					} `json:"reactions"`
				} `json:"message"`
			} `json:"items"`
		}
		most, err := kit.CountSetting(ctx.Connection(), cfgMaxItems, defaultMaxItems)
		if err != nil {
			return kit.Page[ReactedMessage]{}, err
		}
		req := ctx.Request("GET", "/reactions.list", kit.QueryIf("user", in.User), kit.Query("full", true),
			kit.Query("limit", kit.Limit(in.Limit, 50, 100)), kit.QueryIf("cursor", in.Cursor))
		if err := call(ctx, req, &raw); err != nil {
			return kit.Page[ReactedMessage]{}, err
		}
		page := kit.Page[ReactedMessage]{Items: make([]ReactedMessage, 0, len(raw.Items)), Complete: true}
		for _, it := range raw.Items {
			if it.Type != "message" || !channelID.MatchString(it.Channel) || !messageTS.MatchString(it.Message.TS) {
				page.Withhold() // a file or file comment, or a message without a usable conversation or ts
				continue
			}
			rm := ReactedMessage{Channel: it.Channel, Message: projectMessage(it.Message.slackMessage),
				Reactions: []Reaction{}}
			for _, r := range it.Message.Reactions {
				if emojiName.MatchString(r.Name) {
					var users []string
					seen := map[string]bool{}
					for _, u := range r.Users {
						if userID.MatchString(u) && len(users) < most && !seen[u] {
							seen[u] = true
							users = append(users, u)
						}
					}
					re := Reaction{Emoji: r.Name, Count: max(r.Count, 0), Users: users}
					if len(users) < re.Count {
						re.Truncated.Cut("users", re.Count)
					}
					rm.Reactions = append(rm.Reactions, re)
				}
			}
			page.Items = append(page.Items, rm)
		}
		if next := raw.Metadata.NextCursor; next != "" {
			page.Next, page.Complete = next, false
		}
		return page, nil
	},
}

// --- slack.reaction.remove ---

// ReactionRemove takes back the account's reaction on a message (reactions.remove). Removing a reaction the
// account didn't add is no_reaction (conflict), so a retry can't remove anything else.
var ReactionRemove = kit.Op[ReactionAddIn, Reacted]{
	ID: "slack.reaction.remove", Version: 1, Title: "Remove own reaction",
	Summary: `Remove :{name}: from message {timestamp} in Slack channel {channel}`,
	Targets: kit.Targets{"channel": canonicalChannel, "timestamp": canonicalTS},
	Preview: func(_ kit.Ctx, in ReactionAddIn) (kit.Preview, error) {
		return kit.Preview{Before: ":" + in.Name + ":",
			Text:      "Remove the reaction :" + in.Name + ": from message " + in.Timestamp + " in " + where(in.Channel),
			RiskNotes: []string{"Every member of the conversation sees the reaction disappear."}}, nil
	},
	Run: func(ctx kit.Ctx, in ReactionAddIn) (Reacted, error) {
		body := map[string]any{"channel": in.Channel, "timestamp": in.Timestamp, "name": in.Name}
		var raw envelope
		if err := call(ctx, ctx.Request("POST", "/reactions.remove", kit.JSON(body)), &raw); err != nil {
			return Reacted{}, err
		}
		return Reacted{Channel: in.Channel, Timestamp: in.Timestamp, Reaction: in.Name}, nil
	},
}

// --- slack.conversation.mark ---

// MarkIn moves the account's read position in a conversation.
type MarkIn struct {
	Channel string `json:"channel" kelso:"summary,target" doc:"Conversation id: C… or G… (channel, public or private) or D… (direct message)" jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
	TS      string `json:"ts" kelso:"summary,target" doc:"The newest message to count as read (its ts)" jsonschema:"pattern=^[1-9][0-9]*[.][0-9]{6}$,minLength=8,maxLength=19"`
}

// Marked is what marking returns.
type Marked struct {
	Channel string `json:"channel"`
	TS      string `json:"ts"`
}

// ConversationMark marks a conversation read up to a message (conversations.mark, a user token with the
// conversation type's write scope). Only the account's own read state changes; the same mark twice is the same
// state.
var ConversationMark = kit.Op[MarkIn, Marked]{
	ID: "slack.conversation.mark", Version: 1, Title: "Mark read",
	Summary: "Mark Slack channel {channel} read up to message {ts}",
	Targets: kit.Targets{"channel": canonicalChannel, "ts": canonicalTS},
	Preview: func(_ kit.Ctx, in MarkIn) (kit.Preview, error) {
		return kit.Preview{Text: "Mark " + where(in.Channel) + " read up to message " + in.TS,
			RiskNotes: []string{"Changes only the account's own read state: unread badges up to that message clear on its devices; nobody else is notified."}}, nil
	},
	Run: func(ctx kit.Ctx, in MarkIn) (Marked, error) {
		var raw envelope
		body := map[string]any{"channel": in.Channel, "ts": in.TS}
		if err := call(ctx, ctx.Request("POST", "/conversations.mark", kit.JSON(body)), &raw); err != nil {
			return Marked{}, err
		}
		return Marked(in), nil
	},
}

// --- slack.dm.message.list ---

// DMListIn reads recent messages of the account's direct conversations.
type DMListIn struct {
	Oldest string `json:"oldest" kelso:"summary" doc:"Only messages after this ts" jsonschema:"pattern=^[0-9]+[.][0-9]+$,maxLength=24"`
	kit.PageInput
	kit.View
}

// DMPage is a page of direct messages, conversation by conversation (each conversation's newest first). Limit
// bounds the messages of a page, and the cursor resumes where the page stopped, inside a conversation if need be.
// Partial lists the conversations of the page with messages since oldest the listing can't page to (a message
// without a usable ts to resume after): the page says service_cap; read them with slack.message.list. A message
// without a usable ts is withheld and counted, a conversation without a usable id withheld without a count. Skipped
// lists the conversations Slack listed but whose history it answered channel_not_found for (the Slackbot IM of a
// user who never opened it): Slack has no history of them to give, so they leave nothing to read and complete
// doesn't count them.
type DMPage struct {
	Items   []ChannelMessage `json:"items"`
	Partial []string         `json:"partial,omitempty" doc:"Conversations of this page with more messages since oldest than the listing can page to (a message without a usable ts to resume after): read them with slack.message.list."`
	Skipped []string         `json:"skipped,omitempty" doc:"Conversations Slack listed but whose history it answered channel_not_found for (such as the Slackbot IM of a user who never opened it): Slack gives no history of them, so there is nothing more to read there, and complete doesn't count them."`
	Next    string           `json:"next,omitempty"`
	kit.PageState
}

// dmResume separates the parts of slack.dm.message.list's cursor: Slack's listing cursor, the conversation the
// page resumes at and the ts its messages resume before, empty for all of them ("<cursor>\x1f<conversation>\x1f<ts>";
// the kit seals the whole). A cursor without it is Slack's alone.
const dmResume = "\x1f"

// dmListed is how many conversations slack.dm.message.list asks conversations.list for at a time: its most, one
// listing and a history request each within one run's request cap (kit.MaxRequests), whatever the page's limit.
const dmListed = 32

// DMMessageList lists the account's direct conversations (IMs and group DMs: conversations.list with types im
// and mpim, im:read and mpim:read) and reads each one's messages since oldest (conversations.history, im:history
// and mpim:history), one request per conversation, until the page holds limit messages (the
// limit paged over conversations, so limit 2 answered 5 messages). A conversation with more messages than the
// rest of the page holds ends the page, and the cursor resumes it before its oldest message on the page (Slack's
// latest). A conversation without messages since oldest takes no room: the page reads on through the next listing
// pages, as far as one run's request cap allows, so a page is empty only at the end of the listing. A new
// direct conversation shows up as soon as it is listed. A conversation whose history Slack answers
// channel_not_found for is skipped and named in skipped; every other error fails the call. A skipped conversation
// has no history to read later, so it leaves the page complete; a page that is not complete without a next says why
// in incomplete (partial conversations, service_cap, are read with slack.message.list).
var DMMessageList = kit.Op[DMListIn, DMPage]{
	ID: "slack.dm.message.list", Version: 1, Title: "List direct messages",
	Summary: "Read Slack direct messages of {connection} since {oldest}",
	Run: func(ctx kit.Ctx, in DMListIn) (DMPage, error) {
		if !tsLike.MatchString(in.Oldest) {
			return DMPage{}, invalidArg("oldest is a ts")
		}
		limit := kit.Limit(in.Limit, 10, 32)
		parts := strings.Split(in.Cursor, dmResume)
		cursor, resume, latest := parts[0], "", ""
		if len(parts) == 3 && channelID.MatchString(parts[1]) && (parts[2] == "" || messageTS.MatchString(parts[2])) {
			resume, latest = parts[1], parts[2]
		}
		page := DMPage{Items: []ChannelMessage{}, Complete: true}
		sent := 0
		// One listing page after another while the page has room: a conversation without messages since oldest
		// takes no room, so a page is empty only at the end of the listing (limit 2 listed two
		// conversations a page and gave pages of 2, 0, 2 and 1 messages). A listing asks for dmListed conversations,
		// or as many as the run's request cap still reads (kit.MaxRequests: the listing and one history request
		// each). A resumed page lists dmListed from the cursor, so it finds the conversation a smaller listing
		// stopped in.
		for listed := dmListed; ; listed = min(dmListed, kit.MaxRequests-sent-1) {
			var list struct {
				envelope
				Channels []struct {
					ID string `json:"id"`
				} `json:"channels"`
			}
			req := ctx.Request("GET", "/conversations.list", kit.Query("types", "im,mpim"), kit.Query("exclude_archived", true),
				kit.Query("limit", listed), kit.QueryIf("cursor", cursor))
			sent++
			if err := call(ctx, req, &list); err != nil {
				return DMPage{}, err
			}
			if len(list.Channels) > listed {
				// More conversations than asked for: reading each could pass the request cap of one run (kit.MaxRequests)
				// and fail only after many requests, and reading some would skip the rest (the cursor follows Slack's
				// whole page). No smaller limit helps, so it is the service's answer that is wrong.
				return DMPage{}, kit.ErrUpstreamBody
			}
			start := 0
			for i, c := range list.Channels {
				if resume != "" && c.ID == resume {
					start = i // the conversation the previous page stopped in; one closed meanwhile starts the page over
				}
			}
			for _, c := range list.Channels[start:] {
				if !channelID.MatchString(c.ID) {
					page.WithholdUncounted() // a conversation without a usable id: its messages can't be read or named
					continue
				}
				if len(page.Items) == limit {
					// The page is full before this conversation: the next page starts with it.
					page.Next, page.Complete = cursor+dmResume+c.ID+dmResume, false
					return page, nil
				}
				var hist struct {
					envelope
					HasMore  bool           `json:"has_more"`
					Messages []slackMessage `json:"messages"`
				}
				before := "" // Slack's latest: the conversation resumes before the last message of the previous page
				if c.ID == resume {
					before = latest
				}
				want := limit - len(page.Items)
				req := ctx.Request("GET", "/conversations.history", kit.Query("channel", c.ID), kit.QueryIf("oldest", historyOldest(in.Oldest)),
					kit.QueryIf("latest", before), kit.Query("limit", want))
				sent++
				if err := call(ctx, req, &hist); err != nil {
					if hist.Error == "channel_not_found" {
						// Slack lists the Slackbot IM of a user who never opened it but has no history of it: one such
						// conversation doesn't fail the others. It is named; there is nothing more to read of it. Any
						// other error (missing scope, rate limit, a token revoked) fails the call.
						page.Skipped = append(page.Skipped, c.ID)
						continue
					}
					return DMPage{}, err
				}
				last := ""
				for _, m := range hist.Messages[:min(len(hist.Messages), want)] {
					if !messageTS.MatchString(m.TS) {
						page.Withhold() // a message without a usable ts can't be addressed
						continue
					}
					page.Items = append(page.Items, ChannelMessage{Channel: c.ID, Message: projectMessage(m)})
					last = m.TS
				}
				if hist.HasMore || hist.Metadata.NextCursor != "" || len(hist.Messages) > want {
					if last == "" {
						// nothing to resume after: the listing can't page to the rest of this conversation
						page.Partial = append(page.Partial, c.ID)
						page.Short(kit.IncompleteServiceCap)
						continue
					}
					// More of this conversation than the page holds: the next page resumes it before its last message
					// here.
					page.Next, page.Complete = cursor+dmResume+c.ID+dmResume+last, false
					return page, nil
				}
			}
			next := list.Metadata.NextCursor
			if next == "" {
				return page, nil
			}
			if len(page.Items) == limit || kit.MaxRequests-sent < 2 || next == cursor {
				// Full, or the run can't read another conversation: the next page starts with the next listing page.
				page.Next, page.Complete = next, false
				return page, nil
			}
			cursor, resume, latest = next, "", ""
		}
	},
}

// tsLike is a ts as the read inputs take it (any decimal; Slack compares numerically).
var tsLike = regexp.MustCompile(`^[0-9]{1,12}[.][0-9]{1,6}$`)

// --- slack.thread.get ---

// ThreadIn reads one thread.
type ThreadIn struct {
	Channel string `json:"channel" kelso:"summary,target" doc:"Conversation id of the thread: C… or G… (channel, public or private) or D… (direct message)" jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
	TS      string `json:"ts" kelso:"summary,target" doc:"The thread's parent message (its ts)" jsonschema:"pattern=^[1-9][0-9]*[.][0-9]{6}$,minLength=8,maxLength=19"`
	Oldest  string `json:"oldest,omitempty" kelso:"summary" doc:"Only replies after this ts (the parent is always listed first)" jsonschema:"pattern=^[0-9]+[.][0-9]+$,maxLength=24"`
	kit.PageInput
	kit.View
}

// ThreadPage is a page of one thread: the parent first, then the replies, oldest first. Every item's thread_ts is
// the thread's, so each item is a part of the thread item (slack.thread).
type ThreadPage struct {
	Channel  string    `json:"channel"`
	ThreadTS string    `json:"thread_ts"`
	Items    []Message `json:"items"`
	Next     string    `json:"next,omitempty"`
	kit.PageState
}

// ThreadGet reads a thread (conversations.replies). Slack lists the parent first on every page, whatever oldest
// says.
var ThreadGet = kit.Op[ThreadIn, ThreadPage]{
	ID: "slack.thread.get", Version: 1, Title: "Read a thread",
	Summary: "Read the thread of message {ts} in Slack channel {channel}",
	Targets: kit.Targets{"channel": canonicalChannel, "ts": canonicalTS},
	Run: func(ctx kit.Ctx, in ThreadIn) (ThreadPage, error) {
		var raw struct {
			envelope
			Messages []slackMessage `json:"messages"`
		}
		req := ctx.Request("GET", "/conversations.replies", kit.Query("channel", in.Channel), kit.Query("ts", in.TS),
			kit.QueryIf("oldest", in.Oldest), kit.Query("limit", kit.Limit(in.Limit, 50, 200)),
			kit.QueryIf("cursor", in.Cursor))
		if err := call(ctx, req, &raw); err != nil {
			return ThreadPage{}, err
		}
		page := ThreadPage{Channel: in.Channel, ThreadTS: in.TS, Items: make([]Message, 0, len(raw.Messages)), Complete: true}
		for _, m := range raw.Messages {
			if m.TS != in.TS && m.ThreadTS != in.TS {
				page.Withhold() // not of this thread: outside what the policy decided on
				continue
			}
			msg := projectMessage(m)
			msg.ThreadTS = in.TS
			page.Items = append(page.Items, msg)
		}
		if next := raw.Metadata.NextCursor; next != "" {
			page.Next, page.Complete = next, false
		}
		return page, nil
	},
}
