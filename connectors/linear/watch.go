package linear

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"viakelso.com/kelso/connectors/kit"
)

// Watch kinds (09 Watch specs, 23 Per connector). The broker polls with the manifest's fixed queries; this side
// canonicalises a watch's arguments at the gateway and turns the raw pages of an accepted batch into events. It
// sends nothing.
//
//	linear.issue.changed    issues of a team updated after the cursor (archived and trashed ones included):
//	                        issue.created, issue.updated, issue.closed, issue.reopened, issue.deleted (activity)
//	linear.comment.created  comments on a team's issues created after the cursor: issue.commented (comment)
//	linear.notification.received
//	                        the account's issue notifications created after the cursor (no arguments):
//	                        notification.mentioned (comment) for the mentions category, notification.updated
//	                        (activity) for every other, with the category in changes
//
// An issue event's type comes from the issue's newest history entry when it describes this version (its time is
// the issue's updatedAt): a move into a completed or canceled state closes, a move out of one reopens, a trashed
// issue is deleted. Without such an entry, an issue whose createdAt is its updatedAt is created, one closed at its
// updatedAt is closed, and anything else is updated. changes lists the fields the history entry names (state,
// assignee, title, description, labels, priority, …, and any other from/to pair Linear adds), so a change without
// an event type of its own is kept there.

// Watches returns the connector's watch kinds, equal to the manifest's watches section. Connector registers them
// when WatchesEnabled.
func Watches() []kit.WatchKind {
	return []kit.WatchKind{IssueChanged{}, CommentCreated{}, NotificationReceived{}}
}

// watchArgsSchema is the arguments' JSON Schema of both kinds: the team key.
var watchArgsSchema = json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
	`"properties":{"team":{"type":"string","description":"Team key (ENG), as linear.team.list returns it; any case.",` +
	`"minLength":1,"maxLength":16,"pattern":"^[A-Za-z][A-Za-z0-9]*$"}},"required":["team"],"additionalProperties":false}`)

// canonicalWatchArgs validates {"team": key} and returns {"team": KEY}. Any other argument is invalid_input.
func canonicalWatchArgs(args map[string]any) (map[string]any, error) {
	for k := range args {
		if k != "team" {
			return nil, invalidInput("a Linear watch takes one argument, team")
		}
	}
	s, ok := args["team"].(string)
	if !ok {
		return nil, invalidInput("team: a team key is required")
	}
	k, err := CanonicalTeam(nil, s)
	if err != nil {
		return nil, invalidInput("team: not a team key")
	}
	return map[string]any{"team": k}, nil
}

// pageOf decodes a raw page: a GraphQL answer whose data holds root's nodes. A page with GraphQL errors or a non-2xx
// status fails like a call (classified, never quoting the service).
func pageOf(page kit.RawPage, root string) ([]json.RawMessage, error) {
	resp := &kit.Response{Status: page.Status, Header: page.Header, Body: page.Body}
	if resp.Status == 0 {
		resp.Status = 200
	}
	var data map[string]struct {
		Nodes []json.RawMessage `json:"nodes"`
	}
	if err := decode(resp, &data, time.Now()); err != nil {
		return nil, err
	}
	return data[root].Nodes, nil
}

// --- linear.issue.changed ---

// IssueChanged is the watch kind linear.issue.changed.
type IssueChanged struct{}

var issueEvents = []string{"issue.created", "issue.updated", "issue.closed", "issue.reopened", "issue.deleted"}

// Spec implements kit.WatchKind.
func (IssueChanged) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: "linear.issue.changed", Op: "linear.issue.list@1", Item: "linear.issue",
		Args: watchArgsSchema, Events: slices.Clone(issueEvents)}
}

// Canonicalize implements kit.WatchKind.
func (IssueChanged) Canonicalize(_ kit.Ctx, args map[string]any) (map[string]any, error) {
	return canonicalWatchArgs(args)
}

// watchIssue is an issue node of the poll query: an issue with its newest history entry.
type watchIssue struct {
	lnIssue
	History struct {
		Nodes []json.RawMessage `json:"nodes"`
	} `json:"history"`
}

// history is the part of a history entry the event type reads; the rest names changes (changesOf).
type history struct {
	CreatedAt string `json:"createdAt"`
	Actor     *lnRef `json:"actor"`
	FromState *struct {
		Type string `json:"type"`
	} `json:"fromState"`
	ToState *struct {
		Type string `json:"type"`
	} `json:"toState"`
	Trashed bool `json:"trashed"`
}

// Normalize implements kit.WatchKind.
func (IssueChanged) Normalize(_ kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	nodes, err := pageOf(page, "issues")
	if err != nil {
		return nil, err
	}
	out := make([]kit.Event, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, issueEvent(n))
	}
	slices.SortStableFunc(out, func(a, b kit.Event) int { return a.Time.Compare(b.Time) })
	return out, nil
}

// issueEvent turns one issue node into an event; kit.UnusableItem for a node it can't read.
func issueEvent(n json.RawMessage) kit.Event {
	var w watchIssue
	if json.Unmarshal(n, &w) != nil || !uuidRE.MatchString(w.ID) || !identifierRE.MatchString(w.Identifier) {
		return kit.UnusableItem()
	}
	updated, err := time.Parse(time.RFC3339Nano, w.UpdatedAt)
	if err != nil {
		return kit.UnusableItem()
	}
	item, err := json.Marshal(projectIssue(w.lnIssue))
	if err != nil {
		return kit.UnusableItem()
	}
	ev := kit.Event{Type: "issue.updated", Version: w.UpdatedAt, Time: updated.UTC(), Item: item,
		Subject: kit.Subject{Type: "linear.issue", ID: w.ID, URL: w.URL, Title: w.Title}}
	var h *history
	var raw json.RawMessage
	if len(w.History.Nodes) > 0 {
		var e history
		if json.Unmarshal(w.History.Nodes[0], &e) == nil && sameInstant(e.CreatedAt, updated) {
			h, raw = &e, w.History.Nodes[0]
		}
	}
	closed := func(t string) bool { return t == "completed" || t == "canceled" }
	switch {
	case w.Trashed || h != nil && h.Trashed:
		ev.Type, ev.Deleted = "issue.deleted", true
	case h != nil && h.ToState != nil && h.FromState != nil && closed(h.ToState.Type) && !closed(h.FromState.Type):
		ev.Type = "issue.closed"
	case h != nil && h.ToState != nil && h.FromState != nil && !closed(h.ToState.Type) && closed(h.FromState.Type):
		ev.Type = "issue.reopened"
	case h == nil && sameInstant(w.CreatedAt, updated):
		ev.Type = "issue.created"
	case h == nil && closed(w.State.Type) && (sameInstant(w.CompletedAt, updated) || sameInstant(w.CanceledAt, updated)):
		ev.Type = "issue.closed"
	}
	switch {
	case h != nil && h.Actor != nil && uuidRE.MatchString(h.Actor.ID):
		ev.Actor = &kit.Actor{ID: h.Actor.ID, Name: h.Actor.Name}
	case ev.Type == "issue.created" && w.Creator != nil && uuidRE.MatchString(w.Creator.ID):
		ev.Actor = &kit.Actor{ID: w.Creator.ID, Name: w.Creator.Name}
	}
	if raw != nil {
		ev.Changes = changesOf(raw)
	}
	return ev
}

// sameInstant reports whether a Linear timestamp is t to the millisecond.
func sameInstant(s string, t time.Time) bool {
	u, err := time.Parse(time.RFC3339Nano, s)
	return err == nil && u.Truncate(time.Millisecond).Equal(t.Truncate(time.Millisecond))
}

// historyMeta are the keys of a history entry that describe the entry, not a change.
var historyMeta = []string{"id", "createdAt", "updatedAt", "actor", "actorId", "issue", "fromState", "toState"}

// changeName is a change name as events carry it.
var changeName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

// changesOf names the fields a history entry changed: a from/to pair ("fromStateId", "toStateId" → "state"), an
// added or removed list ("addedLabelIds" → "labels"), or a flag that is true ("updatedDescription" → "description",
// "archived"). Null, false and empty values name nothing. Names are snake case, sorted and unique; keys that don't
// make a plain name are dropped. Every change is named: the names are a set of the entry's own field names, so
// Linear's history schema bounds them.
func changesOf(raw json.RawMessage) []string {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	seen := map[string]bool{}
	for k, v := range m {
		v = bytes.TrimSpace(v)
		if slices.Contains(historyMeta, k) || len(v) == 0 || string(v) == "null" || string(v) == "false" ||
			string(v) == "[]" || string(v) == `""` {
			continue
		}
		name := k
		switch {
		case strings.HasPrefix(k, "from") && len(k) > 4 && unicode.IsUpper(rune(k[4])):
			name = k[4:]
		case strings.HasPrefix(k, "to") && len(k) > 2 && unicode.IsUpper(rune(k[2])):
			name = k[2:]
		case strings.HasPrefix(k, "added") && len(k) > 5 && unicode.IsUpper(rune(k[5])):
			name = k[5:]
		case strings.HasPrefix(k, "removed") && len(k) > 7 && unicode.IsUpper(rune(k[7])):
			name = k[7:]
		case strings.HasPrefix(k, "updated") && len(k) > 7 && unicode.IsUpper(rune(k[7])):
			name = k[7:]
		}
		name = strings.TrimSuffix(strings.TrimSuffix(name, "Ids"), "Id")
		if strings.HasPrefix(k, "added") || strings.HasPrefix(k, "removed") {
			name += "s"
		}
		if s := snake(name); changeName.MatchString(s) {
			seen[s] = true
		}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	slices.Sort(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

// snake turns "dueDate" into "due_date".
func snake(s string) string {
	var b strings.Builder
	for i, r := range s {
		if unicode.IsUpper(r) {
			if i > 0 {
				b.WriteByte('_')
			}
			r = unicode.ToLower(r)
		}
		b.WriteRune(r)
	}
	return b.String()
}

// --- linear.comment.created ---

// CommentCreated is the watch kind linear.comment.created.
type CommentCreated struct{}

// Spec implements kit.WatchKind.
func (CommentCreated) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: "linear.comment.created", Op: "linear.comment.list@1", Item: "linear.comment",
		Args: watchArgsSchema, Events: []string{"issue.commented"}}
}

// Canonicalize implements kit.WatchKind.
func (CommentCreated) Canonicalize(_ kit.Ctx, args map[string]any) (map[string]any, error) {
	return canonicalWatchArgs(args)
}

// Normalize implements kit.WatchKind: one issue.commented per new comment; its version is its creation time, so an
// edit of the comment is not a new event.
func (CommentCreated) Normalize(_ kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	nodes, err := pageOf(page, "comments")
	if err != nil {
		return nil, err
	}
	out := make([]kit.Event, 0, len(nodes))
	for _, n := range nodes {
		var c lnComment
		bad := json.Unmarshal(n, &c) != nil
		if !bad && c.Issue.ID == "" && c.Issue.Identifier == "" {
			continue // a comment on something else than an issue
		}
		created, err := time.Parse(time.RFC3339Nano, c.CreatedAt)
		if bad || err != nil || !uuidRE.MatchString(c.ID) || !identifierRE.MatchString(c.Issue.Identifier) {
			out = append(out, kit.UnusableItem())
			continue
		}
		item, err := json.Marshal(projectComment(c))
		if err != nil {
			out = append(out, kit.UnusableItem())
			continue
		}
		ev := kit.Event{Type: "issue.commented", Version: c.CreatedAt, Time: created.UTC(), Item: item,
			Subject: kit.Subject{Type: "linear.comment", ID: c.ID, URL: c.URL, Title: c.Issue.Identifier}}
		if c.User != nil && uuidRE.MatchString(c.User.ID) {
			ev.Actor = &kit.Actor{ID: c.User.ID, Name: c.User.Name}
		}
		out = append(out, ev)
	}
	slices.SortStableFunc(out, func(a, b kit.Event) int { return a.Time.Compare(b.Time) })
	return out, nil
}

// --- linear.notification.received ---

// NotificationReceived is the watch kind linear.notification.received: the account's inbox, so an app learns of
// mentions and assignments in every team without a watch per team.
type NotificationReceived struct{}

// noArgsSchema is the arguments' JSON Schema of a kind without arguments.
var noArgsSchema = json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
	`"additionalProperties":false}`)

// Spec implements kit.WatchKind.
func (NotificationReceived) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: "linear.notification.received", Op: "linear.notification.list@1",
		Item: "linear.notification", Args: noArgsSchema, Events: []string{"notification.mentioned", "notification.updated"}}
}

// Canonicalize implements kit.WatchKind: the kind takes no arguments.
func (NotificationReceived) Canonicalize(_ kit.Ctx, args map[string]any) (map[string]any, error) {
	if len(args) != 0 {
		return nil, invalidInput("linear.notification.received takes no arguments")
	}
	return map[string]any{}, nil
}

// Normalize implements kit.WatchKind: one event per new issue notification; its version is its creation time, so
// reading, snoozing or archiving it is not a new event. A notification that is not about an issue is skipped
// (projectNotification).
func (NotificationReceived) Normalize(_ kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	nodes, err := pageOf(page, "notifications")
	if err != nil {
		return nil, err
	}
	out := make([]kit.Event, 0, len(nodes))
	for _, node := range nodes {
		var n lnNotification
		bad := json.Unmarshal(node, &n) != nil
		if !bad && n.Issue == nil {
			continue // not about an issue
		}
		p, ok := projectNotification(n)
		created, err := time.Parse(time.RFC3339Nano, n.CreatedAt)
		if bad || !ok || err != nil {
			out = append(out, kit.UnusableItem())
			continue
		}
		item, err := json.Marshal(p)
		if err != nil {
			out = append(out, kit.UnusableItem())
			continue
		}
		ev := kit.Event{Type: "notification.updated", Version: n.CreatedAt, Time: created.UTC(), Item: item,
			Subject: kit.Subject{Type: "linear.notification", ID: p.ID, URL: p.URL, Title: p.Issue}}
		switch {
		case p.Category == "mentions" || p.Category == "" && strings.HasSuffix(p.Type, "Mention") ||
			p.Category == "" && strings.HasSuffix(p.Type, "Mentioned"):
			ev.Type = "notification.mentioned"
		case p.Category != "":
			if c := snake(p.Category); changeName.MatchString(c) {
				ev.Changes = []string{c}
			}
		}
		if p.Actor != nil {
			ev.Actor = &kit.Actor{ID: p.Actor.ID, Name: p.Actor.Name}
		}
		out = append(out, ev)
	}
	slices.SortStableFunc(out, func(a, b kit.Event) int { return a.Time.Compare(b.Time) })
	return out, nil
}
