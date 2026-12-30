package jira

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// Watch kind names and event types of atlassian.jira.issue.changed.
const (
	KindIssueChanged = "atlassian.jira.issue.changed"
	ItemIssue        = "atlassian.jira.issue"

	EventCreated   = "issue.created"
	EventUpdated   = "issue.updated"
	EventClosed    = "issue.closed"
	EventReopened  = "issue.reopened"
	EventCommented = "issue.commented"

	// ChangeLeftInvolvement is the change an assignee or reporter watch reports for an issue that left the
	// account's involvement (IssueChanged).
	ChangeLeftInvolvement = "left_involvement"
)

// IssueChanged is the atlassian.jira.issue.changed watch kind: the issues whose updated time moved, of one project, of the
// account's involvement (assignee, reporter, watcher, mentioned) across the site, or both, polled by the broker with
// JQL "[project = <id> AND] [<involvement fragment> AND] updated >= <since> ORDER BY updated ASC" on Jira Cloud's
// /search/jql. The manifest spells out each combination as a request variant (manifest.WatchSpec.Variants), so the
// broker sends only fixed JQL from the manifest with the project id as the one value from the arguments. The page
// carries each issue's fields, its recent comments and its changelog, from which Normalize tells what the change
// was. Arguments: {"project"?: <project id or key>, "involvement"?: <one of the four>}, at least one.
//
// The poll spec renders the since cursor as relative minutes with a non-empty first window (PollCursor render
// "relative_minutes" and start_s), because Jira reads absolute JQL dates in the account's time zone, which the
// broker doesn't know.
//
// An involvement watch sees an issue when it changes while the account is involved: becoming a watcher or being
// mentioned doesn't move an issue's updated time by itself (a mention comes with its comment, which does).
//
// A mentioned watch has no JQL fragment: Jira Cloud's "comment ~ currentUser()" misses mentions written in the new
// issue view (JRACLOUD-72207), so its poll reads every issue updated since the cursor (on the
// site, or in the project) and Normalize keeps the issues one of whose comments mentions the connection's account
// (mentionsAccount); while the account is unknown it keeps none.
//
// An assignee or reporter watch also sees an issue leave (1.3): its poll adds the issues whose field changed away
// from the account since the cursor (InvolvementPollJQL), and Normalize reports each issue no longer assigned to
// (or reported by) the connection's account with ChangeLeftInvolvement in its changes and as its variant
// (kit.Event.Variant), so the event's id differs from any other source's event of the same update (a project
// watch's, which doesn't carry the mark). Which account is the connection's comes from kit.Connection.Account (the
// pinned /self, read with selfID as IsSelf reads it); while it is unknown, or its id can't be read from it, no
// event is marked (fail closed). The mark is the first of the event's changes. A later change to the issue while
// the departure is still inside the poll's window (the previous cursor less the overlap) is reported marked too:
// the mark states that the issue is no longer the account's, so an app applies it again harmlessly. A watcher or
// mentioned watch can't see an issue leave: Jira keeps no history of watchers that JQL can search, and removing one
// doesn't move the updated time.
type IssueChanged struct{}

var _ kit.WatchKind = IssueChanged{}

// issueChangedArgs is the JSON Schema of the watch's arguments.
const issueChangedArgs = `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
	`"additionalProperties":false,"minProperties":1,"properties":{"project":{` +
	`"description":"The project to watch: its numeric id, as atlassian.jira.project.list returns it (not the key).",` +
	`"type":["string","integer"],"pattern":"^[0-9]{1,18}$","minimum":1},"involvement":{` +
	`"description":"Only issues the account is involved in: assignee, reporter, watcher, or mentioned (a comment mentions it).",` +
	`"type":"string","enum":["assignee","reporter","watcher","mentioned"]}}}`

// Spec describes the kind; it equals the manifest's watches entry.
func (IssueChanged) Spec() kit.WatchSpec {
	return kit.WatchSpec{
		Kind: KindIssueChanged, Op: "atlassian.jira.issue.search@1", Item: ItemIssue,
		Args:   json.RawMessage(issueChangedArgs),
		Events: []string{EventCreated, EventUpdated, EventClosed, EventReopened, EventCommented},
	}
}

// WatchAvailable reports whether atlassian.jira.issue.changed is offered: the poll contract's relative since rendering is in
// place (IssueChanged), so it is.
const WatchAvailable = true

// Watch canonicalisation errors (fixed text).
var (
	errWatchUnavailable = invalid("Jira watches are not available yet: the broker can't yet render a Jira date for the poll")
	errWatchArgs        = invalid("watch arguments: project (a numeric project id, as atlassian.jira.project.list returns it; not the key), involvement (assignee, reporter, watcher or mentioned), or both")
	errWatchDataCenter  = invalid("watches on Jira Data Center connections are not supported yet; this connection's host is not a Jira Cloud site")
)

// Canonicalize refuses every watch while WatchAvailable is false; then it is canonicalizeArgs.
func (IssueChanged) Canonicalize(ctx kit.Ctx, args map[string]any) (map[string]any, error) {
	if !WatchAvailable {
		return nil, errWatchUnavailable
	}
	return canonicalizeArgs(ctx, args)
}

// canonicalizeArgs returns {"project"?: "<id>", "involvement"?: "<name>"}, at least one. It sends nothing: the
// gateway canonicalises a watch's arguments with a Ctx that can't send (no lookup runs for a watch), so the project
// is a numeric id (a string of digits or a JSON number), canonicalised without leading zeros as the ops' project
// targets are; a key is refused, as the ops refuse it (a key changes when a project is renamed, and resolving it
// would need a call). The involvement is one of the fixed set (InvolvementJQL); the manifest renders each to its
// fixed JQL fragment. An id is not taken on trust for what the poll returns: for a numeric operand with no project
// of that id, Jira's JQL falls back to a project with that name, so Normalize drops every issue whose project id
// isn't the watch's (kit.RawPage.Args), and the poll never reports a project the watch's target doesn't name. A
// project the account can't browse is an empty poll. A Data Center connection is refused: its search can't be
// polled with this kind's request.
func canonicalizeArgs(ctx kit.Ctx, args map[string]any) (map[string]any, error) {
	if !Cloud(ctx.Connection()) {
		return nil, errWatchDataCenter
	}
	if len(args) == 0 {
		return nil, errWatchArgs
	}
	out := map[string]any{}
	for k, v := range args {
		switch k {
		case "involvement":
			s, ok := v.(string)
			if _, known := involvementJQL[s]; !ok || !known {
				return nil, errWatchArgs
			}
			out[k] = s
		case "project":
		default:
			return nil, errWatchArgs
		}
	}
	v, ok := args["project"]
	if !ok {
		return out, nil
	}
	var s string
	switch t := v.(type) {
	case string:
		s = t
	case json.Number:
		s = t.String()
	case float64:
		if t != float64(int64(t)) || t < 1 || t > 1e17 {
			return nil, errWatchArgs
		}
		s = strconv.FormatInt(int64(t), 10)
	case int:
		s = strconv.Itoa(t)
	case int64:
		s = strconv.FormatInt(t, 10)
	default:
		return nil, errWatchArgs
	}
	id, err := canonicalID(s)
	if err != nil {
		return nil, errWatchArgs
	}
	out["project"] = id
	return out, nil
}

// sameMoment is how close two of Jira's timestamps must be to belong to one change: an issue's updated time and the
// changelog entry or comment that moved it are written in one transaction, a few milliseconds apart.
const sameMoment = 2 * time.Second

// Normalize turns one page of the poll (a /search/jql answer) into events, one per issue, in page order (the poll
// orders by updated time). The event type comes from what happened at the issue's updated time:
//
//   - created within sameMoment of updated, and nothing else: issue.created;
//   - a status change in the changelog: issue.closed when the status is now in the done category, issue.reopened
//     when the resolution was cleared, otherwise issue.updated with "status" in changes;
//   - a comment created then: issue.commented ("comment" in changes);
//   - anything else: issue.updated, with the changed fields the changelog names (unknown fields keep Jira's name).
//
// The event's item is the issue in atlassian.jira.issue.search's item shape with every field. Issues without an id, a
// project or a parsable updated time are unusable (kit.UnusableItem), never guessed at. JQL can't see deleted issues, so
// no event is a deletion.
func (IssueChanged) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	if page.Status != 0 && (page.Status < 200 || page.Status > 299) {
		return nil, &kit.Error{Class: kit.ErrTransient, Status: page.Status, Message: "the poll page is not a success"}
	}
	var raw struct {
		Issues []json.RawMessage `json:"issues"`
	}
	dec := json.NewDecoder(bytes.NewReader(page.Body))
	if err := dec.Decode(&raw); err != nil {
		return nil, kit.ErrUpstreamBody
	}
	host := ctx.Connection().Config["host"]
	project, _ := page.Args["project"].(string) // the source's canonical project id; "" for an involvement watch
	involvement, _ := page.Args["involvement"].(string)
	account := ctx.Connection().Account
	events := make([]kit.Event, 0, len(raw.Issues))
	for _, b := range raw.Issues {
		var is jIssue
		if json.Unmarshal(b, &is) != nil {
			events = append(events, kit.UnusableItem())
			continue
		}
		if project != "" && is.Fields.Project.ID != "" && is.Fields.Project.ID != project {
			continue // JQL's fallback to a project named like the id: never the watch's project
		}
		if involvement == InvolvementMentioned && !mentionsAccount(is, account) {
			continue // the poll reads every updated issue (InvolvementPollJQL)
		}
		ev, ok := normalizeIssue(is, host)
		if !ok {
			events = append(events, kit.UnusableItem())
			continue
		}
		if leftInvolvement(is, involvement, account) {
			// First, not sorted in: the gateway keeps an event's first 32 change names (events.MaxChanges), and
			// changelog names (custom fields included) are the service's, so a sorted-in mark could be cut while the
			// event keeps its variant.
			ev.Changes = append([]string{ChangeLeftInvolvement}, ev.Changes...)
			ev.Variant = ChangeLeftInvolvement
		}
		events = append(events, ev)
	}
	return events, nil
}

// mentionsAccount reports whether one of an issue's comments on the page mentions the connection's account, as
// REST v2 renders a Cloud mention ("[~accountid:<id>]", mentionsIn), whichever view it was written in. It is false
// while the account's id is unknown (fail closed: a mentioned watch then reports no issue rather than every
// updated one). Only the comments the page carries are read; Jira returns an issue's comments oldest first, so on
// an issue with more comments than the page holds a mention in a later one is missed.
func mentionsAccount(is jIssue, account string) bool {
	self, ok := selfID(account)
	if !ok || is.Fields.Comment == nil {
		return false
	}
	found := false
	for _, c := range is.Fields.Comment.Comments {
		eachMention(c.Body, true, func(id string) { found = found || id == self })
	}
	return found
}

// leftInvolvement reports whether an issue of an assignee or reporter watch's page is one the poll's left clause
// found: its assignee (reporter) is not the connection's account, or there is none. It is false for other watches
// and while the account's id is unknown: an account selfID can't read fails closed (no mark), since a false mark
// tells every subscribed app the issue is no longer the user's.
func leftInvolvement(is jIssue, involvement, account string) bool {
	self, ok := selfID(account)
	if !ok {
		return false
	}
	var u *jUser
	switch involvement {
	case InvolvementAssignee:
		u = is.Fields.Assignee
	case InvolvementReporter:
		u = is.Fields.Reporter
	default:
		return false
	}
	return u.id() != self
}

// normalizeIssue builds the event of one issue of a page.
func normalizeIssue(is jIssue, host string) (kit.Event, bool) {
	f := is.Fields
	if _, err := canonicalID(is.ID); err != nil || f.Project.ID == "" || f.Updated == "" {
		return kit.Event{}, false
	}
	updated, ok := parseTime(f.Updated)
	if !ok {
		return kit.Event{}, false
	}
	item := summarise(projectIssue(is, host))
	body, err := json.Marshal(item)
	if err != nil {
		return kit.Event{}, false
	}
	ev := kit.Event{
		Type:    EventUpdated,
		Subject: kit.Subject{Type: ItemIssue, ID: is.ID, URL: item.URL, Title: f.Summary},
		Version: f.Updated,
		Time:    updated.UTC(),
		Item:    body,
	}
	near := func(s string) bool {
		t, ok := parseTime(s)
		return ok && t.Sub(updated).Abs() <= sameMoment
	}

	// What happened at the updated time: changelog entries and comments written then.
	var changes []string
	var actor *jUser
	statusChanged, resolutionCleared := false, false
	if is.Changelog != nil {
		for _, h := range is.Changelog.Histories {
			if !near(h.Created) {
				continue
			}
			if actor == nil {
				actor = h.Author
			}
			for _, it := range h.Items {
				name := changeName(it.Field)
				if name == "" {
					continue
				}
				changes = append(changes, name)
				switch name {
				case "status":
					statusChanged = true
				case "resolution":
					if it.To == nil || *it.To == "" {
						resolutionCleared = true
					}
				}
			}
		}
	}
	commented := false
	if f.Comment != nil {
		for _, c := range f.Comment.Comments {
			switch {
			case near(c.Created):
				commented = true
				changes = append(changes, "comment")
				if actor == nil {
					actor = c.Author
				}
			case near(c.Updated):
				changes = append(changes, "comment")
				if actor == nil {
					actor = c.Author
				}
			}
		}
	}
	slices.Sort(changes)
	changes = slices.Compact(changes)

	switch {
	case near(f.Created) && len(changes) == 0:
		ev.Type = EventCreated
		actor = f.Reporter
	case statusChanged && f.Status.StatusCategory.Key == "done":
		ev.Type = EventClosed
	case statusChanged && resolutionCleared:
		ev.Type = EventReopened
	case commented:
		ev.Type = EventCommented
	}
	ev.Changes = changes
	if actor != nil && actor.id() != "" {
		ev.Actor = &kit.Actor{ID: actor.id(), Name: actor.DisplayName}
	}
	return ev, true
}

// changeNames maps the changelog's field names to the projection's names; any other field keeps Jira's own name,
// lower-cased (custom fields such as "Sprint" or "Story Points" too).
var changeNames = map[string]string{
	"assignee": "assignee", "description": "description", "issuetype": "type", "labels": "labels",
	"priority": "priority", "reporter": "reporter", "resolution": "resolution", "status": "status",
	"summary": "summary", "comment": "comment", "duedate": "due_date",
}

// changeName returns the name a changelog field appears under in changes; "" for an unusable one.
func changeName(field string) string {
	f := strings.ToLower(strings.TrimSpace(field))
	if n, ok := changeNames[f]; ok {
		return n
	}
	if f == "" || len(f) > 64 {
		return ""
	}
	for _, r := range f {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return f
}
