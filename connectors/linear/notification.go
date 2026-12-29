package linear

import (
	"encoding/json"
	"regexp"

	"viakelso.com/kelso/connectors/kit"
)

// Notifications are the account's inbox: one per thing Linear told the viewer about (a mention, an assignment, a
// comment or a status change on an issue it is subscribed to, a reaction, …). Linear's Notification is an
// interface; only issue notifications (IssueNotification: an issue, and a comment for comment notifications) are
// passed on. Every other kind (projects, documents, initiatives, …) names no team, so team-scoped data rules
// and locks couldn't hold for it: the op withholds it (the page is then not complete) and the watch kind skips it.
// An issue notification whose identifier's key is not its issue's team key is withheld too, as everywhere.
//
// Notifications have no team or issue target: they are the account's own, across every team it can see (as
// github.notification.list). A policy that allows by team doesn't allow them (a target rule fails closed);
// allowing linear.notification.list shows the issue titles and the comment text of every team the account
// follows, unless team-scoped data rules and locks (scope: {team: …}, the field map's scope.team) withhold them
// per item. On a shared connection the inbox is the connecting account's own, shown to every principal the policy
// allows the op.
//
// Attribution (source trust and sender rules): a title is its issue's creator's (creator), a comment body its
// comment's author's (comment.user), never the actor's, who only caused the notification (a reaction's actor
// reacted to someone else's comment). Text without a valid author id stays unattributed, so it never counts as a
// trusted author's.

// notificationFields is the selection of a notification: the interface's fields, then the issue notification's.
// The issue's creator and the comment's author are selected for attribution: a notification's actor is who caused
// it, not always who wrote the text (a reaction's actor reacted to someone else's comment).
const notificationFields = `id type category createdAt updatedAt readAt archivedAt snoozedUntilAt actor { id name }
... on IssueNotification { reactionEmoji issue { id identifier title url team { key } creator { id } }
comment { id body user { id } } }`

// lnNotification is a notification as the documents select it.
type lnNotification struct {
	ID             string `json:"id"`
	Type           string `json:"type"`
	Category       string `json:"category"`
	CreatedAt      string `json:"createdAt"`
	UpdatedAt      string `json:"updatedAt"`
	ReadAt         string `json:"readAt"`
	ArchivedAt     string `json:"archivedAt"`
	SnoozedUntilAt string `json:"snoozedUntilAt"`
	Actor          *lnRef `json:"actor"`
	ReactionEmoji  string `json:"reactionEmoji"`
	Issue          *struct {
		ID         string `json:"id"`
		Identifier string `json:"identifier"`
		Title      string `json:"title"`
		URL        string `json:"url"`
		Team       lnKey  `json:"team"`
		Creator    *lnRef `json:"creator"`
	} `json:"issue"`
	Comment *struct {
		ID   string `json:"id"`
		Body string `json:"body"`
		User *lnRef `json:"user"`
	} `json:"comment"`
}

// NotificationComment is the comment a notification is about. Body is free text by its author, User: not always
// the notification's actor (a reaction's actor reacted to this comment). User is absent for a comment Linear names
// no user for (an integration's), and the body is then unattributed.
type NotificationComment struct {
	ID   string `json:"id"`
	User string `json:"user,omitempty"`
	Body string `json:"body,omitempty" kelso:"view=standard"`
}

// Notification is the projection of an issue notification.
type Notification struct {
	ID string `json:"id"`
	// Type is Linear's notification type: issueMentioned, issueCommentMention, issueAssignedToYou,
	// issueNewComment, issueStatusChanged, issueCommentReaction, … (Linear adds types; match category for the
	// broad kind).
	Type string `json:"type"`
	// Category is Linear's grouping of types: mentions, assignments, commentsAndReplies, statusChanges,
	// reactions, subscriptions, reminders, triage, …
	Category string `json:"category,omitempty"`
	Team     string `json:"team"`
	// Issue is the issue's identifier (ENG-123), Title its title (free text by its creator).
	Issue string `json:"issue"`
	Title string `json:"title"`
	// Creator is the id of the issue's creator, who wrote its title.
	Creator string  `json:"creator,omitempty"`
	Actor   *Person `json:"actor,omitempty"`
	Unread  bool    `json:"unread"`
	// CreatedAt is when the notification was made (the change it is about).
	CreatedAt string               `json:"created_at"`
	Comment   *NotificationComment `json:"comment,omitempty"`
	Reaction  string               `json:"reaction,omitempty" kelso:"view=standard"`
	URL       string               `json:"url,omitempty" kelso:"view=standard"`
	ReadAt    string               `json:"read_at,omitempty" kelso:"view=full"`
	Snoozed   string               `json:"snoozed_until,omitempty" kelso:"view=full"`
	Archived  string               `json:"archived_at,omitempty" kelso:"view=full"`
	UpdatedAt string               `json:"updated_at,omitempty" kelso:"view=full"`
}

// notifTypeRE is the shape of a notification type or category (camel case, as Linear writes them), so free text
// never lands in a field an app or a rule matches on.
var notifTypeRE = regexp.MustCompile(`^[a-z][A-Za-z0-9]{0,63}$`)

// emojiRE is the shape of a reaction's emoji name.
var emojiRE = regexp.MustCompile(`^[a-z0-9_+-]{1,40}$`)

// projectNotification projects an issue notification; false withholds one that is not about an issue, whose issue
// is not in the team its identifier names, or that lacks a valid id, type or creation time.
func projectNotification(n lnNotification) (Notification, bool) {
	if !uuidRE.MatchString(n.ID) || !notifTypeRE.MatchString(n.Type) || n.Issue == nil ||
		!identifierRE.MatchString(n.Issue.Identifier) || teamOf(n.Issue.Identifier) != n.Issue.Team.Key ||
		stamp(n.CreatedAt) == "" {
		return Notification{}, false
	}
	out := Notification{ID: n.ID, Type: n.Type, Team: n.Issue.Team.Key, Issue: n.Issue.Identifier,
		Title: n.Issue.Title, Actor: person(n.Actor), Unread: n.ReadAt == "", CreatedAt: stamp(n.CreatedAt),
		URL: n.Issue.URL, ReadAt: stamp(n.ReadAt), Snoozed: stamp(n.SnoozedUntilAt), Archived: stamp(n.ArchivedAt),
		UpdatedAt: stamp(n.UpdatedAt)}
	if notifTypeRE.MatchString(n.Category) {
		out.Category = n.Category
	}
	if out.Actor != nil && !uuidRE.MatchString(out.Actor.ID) {
		out.Actor = nil
	}
	if c := n.Issue.Creator; c != nil && uuidRE.MatchString(c.ID) {
		out.Creator = c.ID
	}
	if n.Comment != nil && uuidRE.MatchString(n.Comment.ID) {
		out.Comment = &NotificationComment{ID: n.Comment.ID, Body: n.Comment.Body}
		if u := n.Comment.User; u != nil && uuidRE.MatchString(u.ID) {
			out.Comment.User = u.ID
		}
	}
	if emojiRE.MatchString(n.ReactionEmoji) {
		out.Reaction = n.ReactionEmoji
	}
	return out, true
}

// --- linear.notification.list ---

// NotificationListIn lists the account's notifications.
type NotificationListIn struct {
	kit.PageInput
	Archived bool `json:"archived,omitempty" kelso:"summary" doc:"Include notifications archived from the inbox (default: the inbox only)."`
	kit.View
}

// NotificationList lists the account's issue notifications, newest first (Linear's default order, createdAt). It
// takes no team or issue, so it has no targets; a notification that is not about an issue is withheld (see
// above), and the page's complete is then false and omitted counts them, which a real inbox with project updates
// often is: complete false doesn't mean the page was cut short, next does. Linear's notification filter has no read state: unread is in
// each item, so the caller filters.
var NotificationList = kit.Op[NotificationListIn, kit.Page[Notification]]{
	ID: "linear.notification.list", Version: 1, Title: "List notifications",
	Summary: "List Linear notifications of {connection}",
	Run: func(ctx kit.Ctx, in NotificationListIn) (kit.Page[Notification], error) {
		vars := pageVars(in.PageInput, 50, 100, map[string]any{})
		if in.Archived {
			vars["archived"] = true
		}
		var raw struct {
			Notifications struct {
				Nodes    []json.RawMessage `json:"nodes"`
				PageInfo pageInfo          `json:"pageInfo"`
			} `json:"notifications"`
		}
		if err := gql(ctx, docNotifications, vars, &raw); err != nil {
			return kit.Page[Notification]{}, err
		}
		page := kit.Page[Notification]{Items: make([]Notification, 0, len(raw.Notifications.Nodes)), Complete: true}
		for _, node := range raw.Notifications.Nodes {
			var n lnNotification
			p, ok := Notification{}, false
			if json.Unmarshal(node, &n) == nil {
				p, ok = projectNotification(n)
			}
			if !ok {
				page.Withhold() // a withheld notification: the page doesn't show everything Linear sent
				continue
			}
			page.Items = append(page.Items, p)
		}
		page.Next = raw.Notifications.PageInfo.rest(&page.PageState)
		return page, nil
	},
}
