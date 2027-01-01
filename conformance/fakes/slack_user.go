package fakes

// The Slack fake's user view: direct conversations (IMs and group DMs) with their
// read scopes, search.messages, reactions.list, reactions.remove and conversations.mark, as Slack documents them
// for a user token. Bot tokens get not_allowed_token_type from search.messages, as from Slack.

import (
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
)

// Direct conversation fixtures.
const (
	SlackDM      = "D0KELSODM1" // an IM of SlackUserID with SlackOutsiderID
	SlackDMOld   = "D0KELSODM2" // an IM of SlackUserID with the former member, no messages
	SlackGroupDM = "G0KELSOMPM" // a group DM of SlackUserID, SlackOutsiderID and the former member
)

// SlackUserViewToken is a user token (SlackUserID) with the scopes of the manifest's oauth_user variant.
var SlackUserViewToken = canary.SlackUser("user-view")

// SlackPeerID is a second workspace member who installed the app too (a second user connection of one app); it is
// in no fixture conversation and not in users.list, so the other fixtures don't change. Tests add
// the conversations they need (AddDM).
const SlackPeerID = "U0KELSOPR2"

// SlackPeerViewToken is SlackPeerID's user token with the oauth_user variant's scopes.
var SlackPeerViewToken = canary.SlackUser("peer-view")

// slackUserScopes are the oauth_user variant's scopes (no channels:write or groups:write: marking a channel read
// is missing_scope).
var slackUserScopes = []string{"channels:read", "groups:read", "im:read", "mpim:read", "channels:history",
	"groups:history", "im:history", "mpim:history", "search:read", "reactions:read", "reactions:write", "users:read",
	"chat:write", "im:write", "mpim:write"}

// userViewFixtures adds the direct conversations and the user view token (newSlack calls it).
func (s *Slack) userViewFixtures(t *Tokens) {
	t.Add(SlackUserViewToken, Grant{Service: ServiceSlack, Account: SlackUserID, Expires: time.Now().Add(24 * time.Hour),
		Scopes: slices.Clone(slackUserScopes)})
	t.Add(SlackPeerViewToken, Grant{Service: ServiceSlack, Account: SlackPeerID, Expires: time.Now().Add(24 * time.Hour),
		Scopes: slices.Clone(slackUserScopes)})
	s.channels = append(s.channels,
		&SlackChannel{ID: SlackDM, IsIM: true, IsPrivate: true, User: SlackOutsiderID, members: []string{SlackUserID, SlackOutsiderID}},
		&SlackChannel{ID: SlackDMOld, IsIM: true, IsPrivate: true, User: "U0KELSOOLD", members: []string{SlackUserID, "U0KELSOOLD"}},
		&SlackChannel{ID: SlackGroupDM, Name: "mpdm-alice--outsider--former-1", IsMPIM: true, IsPrivate: true,
			members: []string{SlackUserID, SlackOutsiderID, "U0KELSOOLD"}},
	)
	s.messages[SlackDM] = []SlackMessage{
		{Type: "message", User: SlackOutsiderID, Text: "hey, can you review the budget draft today?", TS: "1768469700.000600"},
		{Type: "message", User: SlackUserID, Text: "on it", TS: "1768469760.000700"},
	}
	s.messages[SlackGroupDM] = []SlackMessage{
		{Type: "message", User: SlackOutsiderID, Text: "deploy notes are in the doc", TS: "1768469800.000800"},
	}
	// The user's captures: a reaction on a #general message and on the DM.
	s.messages[SlackGeneral][0].Reactions = []SlackReaction{{Name: "eyes", Users: []string{SlackUserID}, Count: 1}}
	s.messages[SlackDM][0].Reactions = []SlackReaction{{Name: "white_check_mark", Users: []string{SlackUserID, SlackOutsiderID}, Count: 2}}
	s.lastRead = map[string]string{}
}

// conversationType is a conversation's type as conversations.list's types parameter names it.
func conversationType(c *SlackChannel) string {
	switch {
	case c.IsIM:
		return "im"
	case c.IsMPIM:
		return "mpim"
	case c.IsPrivate:
		return "private_channel"
	}
	return "public_channel"
}

// typeScopes are the read, history and write scopes of each conversation type.
var typeScopes = map[string][3]string{
	"public_channel":  {"channels:read", "channels:history", "channels:write"},
	"private_channel": {"groups:read", "groups:history", "groups:write"},
	"im":              {"im:read", "im:history", "im:write"},
	"mpim":            {"mpim:read", "mpim:history", "mpim:write"},
}

// listTypes reads conversations.list's types (default public_channel) and checks the token may list each, as
// Slack does (missing_scope otherwise).
func listTypes(w http.ResponseWriter, r *http.Request, g Grant) ([]string, bool) {
	raw := params(r).Get("types")
	if raw == "" {
		raw = "public_channel"
	}
	var types []string
	for _, t := range strings.Split(raw, ",") {
		t = strings.TrimSpace(t)
		sc, ok := typeScopes[t]
		if !ok {
			slackErr(w, "invalid_types")
			return nil, false
		}
		// The fixture grants list public and private channels with either read scope.
		if (t == "im" || t == "mpim") && !needSlackScope(w, g, sc[0]) {
			return nil, false
		}
		types = append(types, t)
	}
	return types, true
}

// historyAllowed reports whether g may read c's history: channels:history or groups:history for channels (the
// fixtures' rule), im:history and mpim:history for direct conversations.
func historyAllowed(w http.ResponseWriter, c *SlackChannel, g Grant) bool {
	switch t := conversationType(c); t {
	case "im", "mpim":
		return needSlackScope(w, g, typeScopes[t][1])
	}
	return needSlackScope(w, g, "channels:history", "groups:history")
}

// slackVisible reports whether the user can read c (a member of a private conversation, anyone in a public channel).
func slackVisible(c *SlackChannel, user string) bool {
	return !c.IsPrivate || slices.Contains(c.members, user)
}

// AddSlackbotDM adds the user's IM with Slackbot as Slack lists it for a user who never opened it:
// conversations.list includes it, conversations.history answers channel_not_found.
func (s *Slack) AddSlackbotDM(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.channels = append(s.channels, &SlackChannel{ID: id, IsIM: true, IsPrivate: true, User: "USLACKBOT",
		members: []string{SlackUserID, "USLACKBOT"}})
	s.setHistoryError(id, "channel_not_found")
}

// SetHistoryError makes conversations.history of a conversation answer ok false with code ("" clears it).
func (s *Slack) SetHistoryError(channel, code string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setHistoryError(channel, code)
}

func (s *Slack) setHistoryError(channel, code string) {
	if s.historyErr == nil {
		s.historyErr = map[string]string{}
	}
	if code == "" {
		delete(s.historyErr, channel)
		return
	}
	s.historyErr[channel] = code
}

// SetSearchIgnoresModifiers makes search.messages ignore in:<#…> and from:<@…>, as a Slack that reads them
// differently (or not at all) would: a test that a connector doesn't rely on them for isolation.
func (s *Slack) SetSearchIgnoresModifiers(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.searchIgnoresModifiers = on
}

// SetSearchFault makes search.messages fail ("" clears it): "ratelimited" answers 429 with Retry-After, as Slack
// rate-limits a method; any other code answers ok false with that error.
func (s *Slack) SetSearchFault(code string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.searchFault = code
}

// searchMessages answers search.messages: every word of the query must appear in the text (case-insensitive), a
// <@U…> word as a mention of that user in either form (<@U…> or <@U…|name>);
// in:<#C…> and from:<@U…> narrow by conversation and author; to:me keeps the direct messages others sent the user
// (its IMs and group DMs); any other word with a colon is a modifier the fake doesn't know and matches nothing. It
// searches every conversation the user can read, member or not, newest first.
func (s *Slack) searchMessages(w http.ResponseWriter, r *http.Request, g Grant) {
	if g.Bot {
		slackErr(w, "not_allowed_token_type")
		return
	}
	switch s.searchFault {
	case "":
	case "ratelimited":
		w.Header().Set("Retry-After", "30")
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "ratelimited"})
		return
	default:
		slackErr(w, s.searchFault)
		return
	}
	if !needSlackScope(w, g, "search:read") {
		return
	}
	p := params(r)
	query := p.Get("query")
	if strings.TrimSpace(query) == "" {
		slackErr(w, "no_query")
		return
	}
	var words []string
	in, from, unknown, toMe := "", "", false, false
	for _, f := range strings.Fields(query) {
		switch {
		case f == "to:me":
			toMe = true
		case strings.HasPrefix(f, "in:<#") && strings.HasSuffix(f, ">"):
			in, _, _ = strings.Cut(strings.TrimSuffix(strings.TrimPrefix(f, "in:<#"), ">"), "|")
		case strings.HasPrefix(f, "from:<@") && strings.HasSuffix(f, ">"):
			from = strings.TrimSuffix(strings.TrimPrefix(f, "from:<@"), ">")
		case strings.Contains(f, ":"):
			unknown = true
		default:
			words = append(words, strings.ToLower(f))
		}
	}
	if s.searchIgnoresModifiers {
		in, from = "", ""
	}
	type match struct {
		c *SlackChannel
		m SlackMessage
	}
	var found []match
	for _, c := range s.channels {
		if unknown || !slackVisible(c, g.Account) || (in != "" && c.ID != in) ||
			(toMe && !slackDirectOf(c, g.Account)) {
			continue
		}
		for _, m := range s.messages[c.ID] {
			if (from != "" && m.User != from) || (toMe && m.User == g.Account) {
				continue
			}
			text := strings.ToLower(m.Text)
			ok := true
			for _, wd := range words {
				if u, isMention := strings.CutPrefix(wd, "<@"); isMention && strings.HasSuffix(u, ">") {
					u = strings.TrimSuffix(u, ">")
					ok = ok && (strings.Contains(text, "<@"+u+">") || strings.Contains(text, "<@"+u+"|"))
					continue
				}
				ok = ok && strings.Contains(text, wd)
			}
			if ok {
				found = append(found, match{c, m})
			}
		}
	}
	sort.SliceStable(found, func(i, j int) bool { return cmpTS(found[i].m.TS, found[j].m.TS) > 0 })
	count, _ := strconv.Atoi(p.Get("count"))
	if count <= 0 || count > 100 {
		count = 20
	}
	page, _ := strconv.Atoi(p.Get("page"))
	page = max(page, 1)
	pages := max((len(found)+count-1)/count, 1)
	start := min((page-1)*count, len(found))
	// Cursormark paging, as Slack documents it: cursor=* starts, and each answer's response_metadata.next_cursor
	// resumes (empty after the last match); page numbers, bounded at 100 by Slack, don't apply then.
	cursor, next := p.Get("cursor"), ""
	if cursor != "" {
		start = 0
		if cursor != "*" {
			off, err := strconv.Atoi(strings.TrimPrefix(cursor, "mark:"))
			if err != nil || !strings.HasPrefix(cursor, "mark:") || off < 0 || off > len(found) {
				slackErr(w, "invalid_cursor")
				return
			}
			start = off
		}
		page = start/count + 1
	}
	end := min(start+count, len(found))
	if cursor != "" && end < len(found) {
		next = "mark:" + strconv.Itoa(end)
	}
	matches := []any{}
	for _, f := range found[start:end] {
		// As Slack: a match carries no thread_ts; a reply's permalink names its thread (thread_ts and cid).
		link := "https://kelso-test.slack.com/archives/" + f.c.ID + "/p" + strings.ReplaceAll(f.m.TS, ".", "")
		if f.m.ThreadTS != "" && f.m.ThreadTS != f.m.TS {
			link += "?thread_ts=" + f.m.ThreadTS + "&cid=" + f.c.ID
		}
		matches = append(matches, map[string]any{"type": "message", "iid": "iid-" + f.m.TS, "ts": f.m.TS,
			"text": f.m.Text, "user": f.m.User, "username": "u", "team": SlackTeamID,
			"permalink": link,
			"channel": map[string]any{"id": f.c.ID, "name": f.c.Name, "is_im": f.c.IsIM, "is_mpim": f.c.IsMPIM,
				"is_private": f.c.IsPrivate}})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "query": query, "messages": map[string]any{
		"total": len(found), "matches": matches,
		"paging":     map[string]any{"count": count, "total": len(found), "page": page, "pages": pages},
		"pagination": map[string]any{"total_count": len(found), "page": page, "per_page": count, "page_count": pages}},
		"response_metadata": map[string]string{"next_cursor": next}})
}

// reactionsList answers reactions.list: the messages user (default the token's) reacted to in conversations the
// token can read, newest message first, with cursor pages. Without full, only the first reactions are listed (the
// fake lists all; the connector always asks full).
func (s *Slack) reactionsList(w http.ResponseWriter, r *http.Request, g Grant) {
	if !needSlackScope(w, g, "reactions:read") {
		return
	}
	p := params(r)
	user := p.Get("user")
	if user == "" {
		user = g.Account
	}
	type item struct {
		Type    string       `json:"type"`
		Channel string       `json:"channel"`
		Message SlackMessage `json:"message"`
	}
	var items []item
	for _, c := range s.channels {
		if !slackVisible(c, g.Account) {
			continue
		}
		for _, m := range s.messages[c.ID] {
			if slices.ContainsFunc(m.Reactions, func(x SlackReaction) bool { return slices.Contains(x.Users, user) }) {
				items = append(items, item{Type: "message", Channel: c.ID, Message: m})
			}
		}
	}
	sort.SliceStable(items, func(i, j int) bool { return cmpTS(items[i].Message.TS, items[j].Message.TS) > 0 })
	page, next := cursorPage(items, p)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "items": page, "response_metadata": map[string]string{"next_cursor": next}})
}

// reactionsRemove answers reactions.remove: the token's own reaction only (no_reaction otherwise).
func (s *Slack) reactionsRemove(w http.ResponseWriter, r *http.Request, g Grant) {
	if !needSlackScope(w, g, "reactions:write") {
		return
	}
	p := params(r)
	c := s.channel(w, r, g, true)
	if c == nil {
		return
	}
	m := s.message(c.ID, p.Get("timestamp"))
	if m == nil {
		slackErr(w, "message_not_found")
		return
	}
	name := p.Get("name")
	for i := range m.Reactions {
		x := &m.Reactions[i]
		if x.Name != name || !slices.Contains(x.Users, g.Account) {
			continue
		}
		x.Users = slices.DeleteFunc(x.Users, func(u string) bool { return u == g.Account })
		x.Count--
		if x.Count <= 0 {
			m.Reactions = slices.Delete(m.Reactions, i, i+1)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	slackErr(w, "no_reaction")
}

// conversationsMark answers conversations.mark: a member with the conversation type's write scope moves its read
// position to ts (a well-formed ts; Slack doesn't check the message exists).
func (s *Slack) conversationsMark(w http.ResponseWriter, r *http.Request, g Grant) {
	c := s.channel(w, r, g, true)
	if c == nil {
		return
	}
	if !needSlackScope(w, g, typeScopes[conversationType(c)][2]) {
		return
	}
	ts := params(r).Get("ts")
	sec, frac, ok := strings.Cut(ts, ".")
	if _, err := strconv.ParseUint(sec, 10, 40); err != nil || !ok || len(frac) != 6 {
		slackErr(w, "invalid_timestamp")
		return
	}
	s.lastRead[g.Account+"/"+c.ID] = ts
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// conversationsOpen answers conversations.open for one user (a direct conversation; im:write): the account's IM
// with the user, opened when there is none unless prevent_creation is true, which answers channel_not_found then
// (the fake's reading of Slack's "used to see if there is an existing dm"). An unknown user is user_not_found;
// several users (a group DM) are not modelled (invalid_arguments).
func (s *Slack) conversationsOpen(w http.ResponseWriter, r *http.Request, g Grant) {
	if !needSlackScope(w, g, "im:write") {
		return
	}
	p := params(r)
	user := p.Get("users")
	if user == "" || strings.Contains(user, ",") || user == g.Account {
		slackErr(w, "invalid_arguments")
		return
	}
	if !slices.ContainsFunc(s.users, func(u SlackUser) bool { return u.ID == user }) {
		slackErr(w, "user_not_found")
		return
	}
	for _, c := range s.channels {
		if c.IsIM && len(c.members) == 2 && slices.Contains(c.members, g.Account) && slices.Contains(c.members, user) {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "channel": map[string]any{"id": c.ID}})
			return
		}
	}
	if p.Get("prevent_creation") == "true" {
		slackErr(w, "channel_not_found")
		return
	}
	s.opened++
	id := "D0KELSONW" + strconv.Itoa(s.opened)
	s.channels = append(s.channels, &SlackChannel{ID: id, IsIM: true, IsPrivate: true, User: user,
		members: []string{g.Account, user}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "channel": map[string]any{"id": id}})
}

// LastRead returns user's read position in a conversation (conversations.mark), "" if never marked.
func (s *Slack) LastRead(user, channel string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastRead[user+"/"+channel]
}

// Slack repeats the parent outside the reply limit and bounds on every page.
// A latest bound selects the newest replies; oldest alone selects the earliest.
func threadPage(msgs []SlackMessage, ts string, p map[string][]string) ([]SlackMessage, string, bool) {
	var parent *SlackMessage
	var replies []SlackMessage
	for _, m := range msgs {
		switch {
		case m.TS == ts:
			pm := m
			if pm.ThreadTS == "" && pm.ReplyCount > 0 {
				pm.ThreadTS = pm.TS
			}
			parent = &pm
		case m.ThreadTS == ts && inWindow(m.TS, p):
			replies = append(replies, m)
		}
	}
	if parent == nil && len(replies) == 0 {
		return nil, "", false
	}
	if len(p["limit"]) == 0 {
		p = clonedParams(p)
		p["limit"] = []string{"1000"}
	}
	oldest, latest := url.Values(p).Get("oldest"), url.Values(p).Get("latest")
	newest := latest != "" && latest != "0" || oldest == "" || oldest == "0"
	if newest {
		slices.Reverse(replies)
	}
	page, next := cursorPage(replies, p)
	if newest {
		slices.Reverse(page)
	}
	if parent != nil {
		page = append([]SlackMessage{*parent}, page...)
	}
	return page, next, true
}

func clonedParams(p map[string][]string) map[string][]string {
	out := make(map[string][]string, len(p)+1)
	for k, v := range p {
		out[k] = v
	}
	return out
}

// AddDM opens a direct conversation of the given members (an IM for two, a group DM for more), as when someone
// writes to the account for the first time: it shows in conversations.list (types im or mpim) from then on.
func (s *Slack) AddDM(id string, members ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := &SlackChannel{ID: id, IsPrivate: true, members: slices.Clone(members)}
	if len(members) == 2 {
		c.IsIM = true
		c.User = members[1]
	} else {
		c.IsMPIM, c.Name = true, "mpdm-"+strings.Join(members, "--")+"-1"
	}
	s.channels = append(s.channels, c)
}

// slackDirectOf reports whether c is a direct conversation (an IM or a group DM) of account: what to:me searches.
func slackDirectOf(c *SlackChannel, account string) bool {
	return (c.IsIM || c.IsMPIM) && slices.Contains(c.members, account)
}
