package github

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Watch kinds (23 Per connector). The broker polls them from the manifest's poll specs; this file is their Go
// side at the gateway: the arguments' canonical form and the normalisers that turn a polled page into events.
//
//	github.issue.changed           issues of one repository, polled with since; pull requests in the listing are
//	                               skipped (github.pull.changed reports them)
//	github.pull.changed            pull requests of one repository, polled conditionally (ETag)
//	github.notification.received   the account's unread notification threads, polled conditionally
//
// A listing shows each item as it is now, not what changed, so the event type comes from the item's own
// timestamps: an item whose updated_at is within changeWindow of its created_at was created, one closed (or merged)
// within changeWindow of its updated_at was closed (merged), and anything else is an update. A new comment or review
// is such an update; the manifest gives issue.updated and pull.updated the comment class's cap for that reason.
// Reopening is an update too: GitHub records no reopening time. GitHub reports no deletions in these listings, and
// none are invented.
//
// Normalisers never call GitHub and never guess: an item without a usable id, repository or updated_at is skipped.
// Items keep GitHub's numeric ids (notification threads their string ids), so an event's subject and item reference
// equal those of the same item read through the kind's op.

// Event types the kinds emit (api/schemas/latency-classes.json).
const (
	EventIssueCreated        = "issue.created"
	EventIssueUpdated        = "issue.updated"
	EventIssueClosed         = "issue.closed"
	EventPullCreated         = "pull.created"
	EventPullUpdated         = "pull.updated"
	EventPullClosed          = "pull.closed"
	EventPullMerged          = "pull.merged"
	EventNotifMentioned      = "notification.mentioned"
	EventNotifReviewRequired = "notification.review_requested"
	EventNotifUpdated        = "notification.updated"
)

// Watch kind names and their item types.
const (
	KindIssueChanged         = "github.issue.changed"
	KindPullChanged          = "github.pull.changed"
	KindNotificationReceived = "github.notification.received"

	ItemIssue        = "github.issue"
	ItemPull         = "github.pull"
	ItemNotification = "github.notification"
)

// Item types of reads that no watch kind has.
const (
	ItemRepo          = "github.repo"
	ItemComment       = "github.comment"
	ItemReviewComment = "github.review_comment"
	ItemReview        = "github.review"
)

// changeWindow is how close two of an item's timestamps must be to count as one change: GitHub stamps a creation
// or a close and the update it causes within a second or two.
const changeWindow = 5 * time.Second

// maxPageItems bounds the items of one page: GitHub returns at most 100.
const maxPageItems = 1000

// Watches returns the connector's watch kinds, in the order of the manifest's watches (by kind).
func Watches() []kit.WatchKind {
	return []kit.WatchKind{IssueChanged, NotificationReceived, PullChanged}
}

// watchKind implements kit.WatchKind with a spec, an argument canonicaliser and a normaliser.
type watchKind struct {
	spec      kit.WatchSpec
	canon     func(args map[string]any) (map[string]any, error)
	normalize func(body []byte) ([]kit.Event, error)
}

func (w watchKind) Spec() kit.WatchSpec {
	s := w.spec
	s.Args = slices.Clone(s.Args)
	s.Events = slices.Clone(s.Events)
	return s
}

func (w watchKind) Canonicalize(_ kit.Ctx, args map[string]any) (map[string]any, error) {
	return w.canon(args)
}

// Normalize implements kit.WatchKind. A 304 (nothing changed) has no events; any other status but 200 is refused.
func (w watchKind) Normalize(_ kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	switch page.Status {
	case 304:
		return nil, nil
	case 200:
		return w.normalize(page.Body)
	default:
		return nil, errPageStatus
	}
}

var (
	errPageStatus = &kit.Error{Class: kit.ErrInvalidInput, Message: "a watch page must be a 200 or 304 response"}
	errPageShape  = &kit.Error{Class: kit.ErrInvalidInput, Message: "a watch page must be a JSON array of at most 1000 items"}
	errArgs       = &kit.CallError{Code: problem.InvalidInput, Reason: "watch arguments: owner and name of a repository, nothing else"}
	errNoArgs     = &kit.CallError{Code: problem.InvalidInput, Reason: "watch arguments: this kind takes none"}
)

// repoArgsSchema is the JSON Schema of the repository kinds' arguments. Owners and names are accepted in any case
// and canonicalised to lower case.
var repoArgsSchema = json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
	`"additionalProperties":false,"required":["owner","name"],"properties":{` +
	`"owner":{"type":"string","minLength":1,"maxLength":39,"pattern":"^[A-Za-z0-9][A-Za-z0-9-]*$","description":"Repository owner: a user or organisation login."},` +
	`"name":{"type":"string","minLength":1,"maxLength":100,"pattern":"^[A-Za-z0-9._-]*[A-Za-z0-9_-][A-Za-z0-9._-]*$","description":"Repository name without the owner."}}}`)

// noArgsSchema is the JSON Schema of a kind without arguments.
var noArgsSchema = json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","additionalProperties":false}`)

// canonRepoArgs canonicalises {owner, name}: both required, strings, lower case; nothing else.
func canonRepoArgs(args map[string]any) (map[string]any, error) {
	if len(args) != 2 {
		return nil, errArgs
	}
	owner, ok1 := args["owner"].(string)
	name, ok2 := args["name"].(string)
	if !ok1 || !ok2 {
		return nil, errArgs
	}
	o, err1 := CanonicalOwner(nil, owner)
	n, err2 := CanonicalName(nil, name)
	if err1 != nil || err2 != nil {
		return nil, errArgs
	}
	return map[string]any{"owner": o, "name": n}, nil
}

func canonNoArgs(args map[string]any) (map[string]any, error) {
	if len(args) != 0 {
		return nil, errNoArgs
	}
	return map[string]any{}, nil
}

// IssueChanged is github.issue.changed: issues of one repository created, updated or closed.
var IssueChanged kit.WatchKind = watchKind{
	spec: kit.WatchSpec{Kind: KindIssueChanged, Op: "github.issue.list@1", Item: ItemIssue, Args: repoArgsSchema,
		Events: []string{EventIssueClosed, EventIssueCreated, EventIssueUpdated}},
	canon:     canonRepoArgs,
	normalize: normalizeIssues,
}

// PullChanged is github.pull.changed: pull requests of one repository created, updated, closed or merged.
var PullChanged kit.WatchKind = watchKind{
	spec: kit.WatchSpec{Kind: KindPullChanged, Op: "github.pull.list@1", Item: ItemPull, Args: repoArgsSchema,
		Events: []string{EventPullClosed, EventPullCreated, EventPullMerged, EventPullUpdated}},
	canon:     canonRepoArgs,
	normalize: normalizePulls,
}

// NotificationReceived is github.notification.received: the account's notification threads that are new or were
// updated (a mention, a review request, any other activity in a thread it follows).
var NotificationReceived kit.WatchKind = watchKind{
	spec: kit.WatchSpec{Kind: KindNotificationReceived, Op: "github.notification.list@1", Item: ItemNotification,
		Args: noArgsSchema, Events: []string{EventNotifMentioned, EventNotifReviewRequired, EventNotifUpdated}},
	canon:     canonNoArgs,
	normalize: normalizeNotifications,
}

// items splits a page (a JSON array) into its raw items.
func items(body []byte) ([]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	var raw []json.RawMessage
	if err := dec.Decode(&raw); err != nil || raw == nil || len(raw) > maxPageItems {
		return nil, errPageShape
	}
	if _, err := dec.Token(); err == nil {
		return nil, errPageShape // trailing data after the array
	}
	return raw, nil
}

// stamp parses a GitHub timestamp (RFC 3339); ok is false for anything else.
func stamp(s string) (time.Time, bool) {
	if len(s) > 40 {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	return t.UTC(), err == nil
}

// near reports whether a (a timestamp, possibly absent) is within changeWindow of t.
func near(a *string, t time.Time) bool {
	if a == nil {
		return false
	}
	at, ok := stamp(*a)
	if !ok {
		return false
	}
	d := t.Sub(at)
	return d >= -changeWindow && d <= changeWindow
}

func encodeItem(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// inOrder sorts events by their change time, oldest first, keeping the page's order for equal times.
func inOrder(evs []kit.Event) []kit.Event {
	slices.SortStableFunc(evs, func(a, b kit.Event) int { return a.Time.Compare(b.Time) })
	return evs
}

func normalizeIssues(body []byte) ([]kit.Event, error) {
	raw, err := items(body)
	if err != nil {
		return nil, err
	}
	var out []kit.Event
	for _, r := range raw {
		var is ghIssue
		bad := json.Unmarshal(r, &is) != nil
		if !bad && is.PullRequest != nil {
			continue // the pull request kind's
		}
		if bad || is.ID <= 0 || is.Number <= 0 {
			out = append(out, kit.UnusableItem())
			continue
		}
		repo := repoFromURL(is.RepositoryURL)
		updated, ok := stamp(is.UpdatedAt)
		if repo == "" || !ok {
			out = append(out, kit.UnusableItem())
			continue
		}
		item, err := encodeItem(summarizeIssue(projectIssue(is, repo)))
		if err != nil {
			out = append(out, kit.UnusableItem())
			continue
		}
		ev := kit.Event{Type: EventIssueUpdated, Version: is.UpdatedAt, Time: updated, Item: item,
			Subject: kit.Subject{Type: ItemIssue, ID: strconv.FormatInt(is.ID, 10), URL: is.HTMLURL, Title: is.Title}}
		switch {
		case is.State == "closed" && near(is.ClosedAt, updated):
			ev.Type, ev.Changes = EventIssueClosed, []string{"state"}
		case near(&is.CreatedAt, updated):
			ev.Type, ev.Actor = EventIssueCreated, actor(is.User)
		}
		out = append(out, ev)
	}
	return inOrder(out), nil
}

func normalizePulls(body []byte) ([]kit.Event, error) {
	raw, err := items(body)
	if err != nil {
		return nil, err
	}
	var out []kit.Event
	for _, r := range raw {
		var p ghPull
		if json.Unmarshal(r, &p) != nil || p.ID <= 0 || p.Number <= 0 {
			out = append(out, kit.UnusableItem())
			continue
		}
		repo := ""
		if p.Base.Repo != nil {
			repo = canonicalFullName(p.Base.Repo.FullName)
		}
		updated, ok := stamp(p.UpdatedAt)
		if repo == "" || !ok {
			out = append(out, kit.UnusableItem())
			continue
		}
		item, err := encodeItem(summarizePull(projectPull(p, repo), p.MergedAt != nil))
		if err != nil {
			out = append(out, kit.UnusableItem())
			continue
		}
		ev := kit.Event{Type: EventPullUpdated, Version: p.UpdatedAt, Time: updated, Item: item,
			Subject: kit.Subject{Type: ItemPull, ID: strconv.FormatInt(p.ID, 10), URL: p.HTMLURL, Title: p.Title}}
		switch {
		case p.State == "closed" && near(p.MergedAt, updated):
			ev.Type, ev.Changes = EventPullMerged, []string{"state"}
		case p.State == "closed" && near(p.ClosedAt, updated):
			ev.Type, ev.Changes = EventPullClosed, []string{"state"}
		case near(&p.CreatedAt, updated):
			ev.Type, ev.Actor = EventPullCreated, actor(p.User)
		}
		out = append(out, ev)
	}
	return inOrder(out), nil
}

func normalizeNotifications(body []byte) ([]kit.Event, error) {
	raw, err := items(body)
	if err != nil {
		return nil, err
	}
	var out []kit.Event
	for _, r := range raw {
		var t ghThread
		if json.Unmarshal(r, &t) != nil || !validThreadID(t.ID) {
			out = append(out, kit.UnusableItem())
			continue
		}
		n := projectThread(t)
		updated, ok := stamp(t.UpdatedAt)
		if n.Repo == "" || !ok {
			out = append(out, kit.UnusableItem())
			continue
		}
		item, err := encodeItem(n)
		if err != nil {
			out = append(out, kit.UnusableItem())
			continue
		}
		ev := kit.Event{Type: EventNotifUpdated, Version: t.UpdatedAt, Time: updated, Item: item,
			Subject: kit.Subject{Type: ItemNotification, ID: t.ID, URL: n.URL, Title: t.Subject.Title}}
		switch t.Reason {
		case "mention", "team_mention":
			ev.Type = EventNotifMentioned
		case "review_requested":
			ev.Type = EventNotifReviewRequired
		default:
			if reasonRE(t.Reason) {
				ev.Changes = []string{t.Reason}
			}
		}
		out = append(out, ev)
	}
	return inOrder(out), nil
}

// validThreadID reports whether s is a thread id as GitHub writes them: 1 to 20 decimal digits.
func validThreadID(s string) bool {
	return s != "" && len(s) <= 20 && strings.Trim(s, "0123456789") == ""
}

// reasonRE reports whether s has the shape of a notification reason (snake case, at most 40 characters), so only
// such a word lands in an event's changes.
func reasonRE(s string) bool {
	if s == "" || len(s) > 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && c != '_' {
			return false
		}
	}
	return true
}

// actor is the author of a creation, as GitHub names them; nil without a login.
func actor(u ghUser) *kit.Actor {
	if u.Login == "" || u.ID <= 0 {
		return nil
	}
	return &kit.Actor{ID: strconv.FormatInt(u.ID, 10), Name: u.Login}
}
