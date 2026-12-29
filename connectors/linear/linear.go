// Package linear is the Linear connector's Go side (09 Connectors): typed ops over Linear's GraphQL API on
// connectors/kit, and its watch kinds (23 Events and watches). Its manifest is api/manifests/linear/v1.yaml; the
// gateway and the broker load the generated JSON, and the broker enforces its routes and fence without trusting
// this code.
//
// Ops:
//
//	linear.team.list              teams the credential can see
//	linear.team.get               one team by its key (1.14.0)
//	linear.state.list             a team's workflow states
//	linear.label.list             a team's labels and the workspace's labels
//	linear.user.list              the workspace's members
//	linear.issue.list, .get       issues of a team; one issue (with its parent, 1.9.0)
//	linear.issue.children.list    an issue's sub-issues, with progress counts (1.9.0)
//	linear.issue.attachment.list  an issue's attachments: links to other services' items (1.10.0)
//	linear.comment.list           comments on an issue, or on a team's issues
//	linear.viewer.get             the connection's user ("me") and its workspace
//	linear.notification.list      the account's issue notifications (its inbox), across teams
//	linear.issue.create           open an issue (outward, at most once; 1.14.0)
//	linear.comment.create         comment on an issue (outward, at most once)
//	linear.issue.update           set an issue's fields: title, description, due date, state, assignee, priority, estimate, labels
//	linear.issue.state.update     move an issue to a workflow state (the status change)
//	linear.issue.assignee.update  assign an issue, or remove its assignee
//	linear.issue.labels.update    add and remove an issue's labels
//	linear.reaction.create        react with an emoji to an issue or one of its comments (at most once)
//
// Watch kinds (watch.go): linear.issue.changed (issues of a team: created, updated, closed, reopened, deleted),
// linear.comment.created (comments on a team's issues) and linear.notification.received (the account's issue
// notifications: mentions, assignments and the rest of its inbox, notification.go), polled with the first-poll
// start (cursor.start_s: $since is non-null) and body paging ({cursor.page}) the manifest's watches section
// declares.
//
// # One endpoint, fixed documents
//
// Every request is POST /graphql. Each op sends only the fixed documents of documents.go, with the input in the
// variables, never in the document: reads send queries (read_post routes), writes send one mutation each, plus the
// query that resolves the issue first. The broker can't tell a query from a mutation by the route, so every route
// pins its op's documents (the manifest's `documents`, hashes of the normalized text): the broker refuses any other
// document on it before sending anything, so a read grant, which a read-only ceiling lets through, can't carry a
// mutation even from a compromised gateway. TestDocuments checks that every document is what its op's kind says,
// and TestManifestDocuments that each route pins exactly the documents its op sends.
//
// # Targets
//
// A team is named by its key ("ENG") and an issue by its identifier ("ENG-123"); the inputs take only the canonical
// (upper-case) spelling, and the canonicalisers accept any case so a policy can canonicalise its rule values. Ops
// that address an issue carry the computed target team, the identifier's key, so a rule on targets.team holds for
// them too. Linear keeps resolving an identifier after its team's key changed (ENG-12 still finds CORE-12), which
// would let a caller reach a team through a key a rule doesn't name: every op that addresses an issue reads the
// issue's current team key first and answers not_found ("moved") when it differs, before it writes anything or
// returns anything it read. Workflow states, labels, users and comments are named by their ids (UUIDs, lower case).
//
// # Errors
//
// Linear answers GraphQL errors in the body ({"errors": [{"message", "extensions": {"code"}}]}), often with HTTP 200
// or 400. They are classified by the error's code (gqlerr.go); the message an error carries is the code or fixed
// text, never the service's own message, which can quote input or content. A transient failure of an at-most-once
// write (issue, comment, reaction) is unknown_outcome.
//
// # Tests
//
// The tests cover the behaviour the design documents (09 Initial connectors, 23 Per connector):
//
//   - "GraphQL errors map to the core classes; messages never quote the service": TestErrorFor, FuzzErrorFor;
//   - "the catalog: ops with their risk, effects and idempotency": TestCatalog;
//   - "reads and writes: requests, projections, previews": the golden cases of TestConformance;
//   - "an identifier under a renamed team key is not followed": TestRenamedTeamKey;
//   - "refresh-token rotation leaves one live refresh token": conformance/fakes TestLinearRefreshRotation.
//
// Not in this version: other ops (projects, cycles, documents, attachments, update of other
// fields, delete and archive, marking notifications read, search, subscribers) and the webhook verification of the
// later webhook ingress.
//
// Like every connector, the package imports only connectors/kit, api/problem and the standard library. It
// never sees a credential.
package linear

import (
	"regexp"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// ID is the connector id; Major its manifest major version.
const (
	ID    = "linear"
	Major = 1
)

// Connector returns the Linear connector's Go side.
func Connector() kit.Connector {
	c := kit.Connector{ID: ID, Major: Major, Ops: Ops()}
	if WatchesEnabled {
		c.Watches = Watches()
	}
	return c
}

// WatchesEnabled gates the watch kinds: on, now that the manifest has its watches section.
const WatchesEnabled = true

// Ops returns every op of the connector, in catalog order.
func Ops() []kit.AnyOp {
	return []kit.AnyOp{
		TeamList, TeamGet, StateList, LabelList, UserList,
		IssueList, IssueGet, IssueChildren, IssueAttachmentList, CommentList, CommentGet, ViewerGet, NotificationList,
		IssueCreate, CommentCreate, IssueUpdate, IssueStateUpdate, IssueAssigneeUpdate, IssueLabelsUpdate, ReactionCreate,
		IssueUploads, UploadDownload, // download.go
		FileUpload, // upload.go
	}
}

// --- targets ---

type constError string

func (e constError) Error() string { return string(e) }

const (
	errNotTeam  = constError("linear: not a team key")
	errNotIssue = constError("linear: not an issue identifier")
	errNotID    = constError("linear: not a Linear id")
)

var (
	teamKeyRE    = regexp.MustCompile(`^[A-Z][A-Z0-9]{0,15}$`)
	identifierRE = regexp.MustCompile(`^([A-Z][A-Z0-9]{0,15})-[1-9][0-9]{0,8}$`)
	uuidRE       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// CanonicalTeam canonicalises a team key: Linear keys are upper case.
func CanonicalTeam(_ kit.Ctx, v string) (string, error) {
	k := asciiCase(v, strings.ToUpper)
	if !teamKeyRE.MatchString(k) {
		return "", errNotTeam
	}
	return k, nil
}

// CanonicalIssue canonicalises an issue identifier ("eng-12" → "ENG-12").
func CanonicalIssue(_ kit.Ctx, v string) (string, error) {
	k := asciiCase(v, strings.ToUpper)
	if !identifierRE.MatchString(k) {
		return "", errNotIssue
	}
	return k, nil
}

// CanonicalID canonicalises a Linear id (a UUID) to lower case.
func CanonicalID(_ kit.Ctx, v string) (string, error) {
	k := asciiCase(v, strings.ToLower)
	if !uuidRE.MatchString(k) {
		return "", errNotID
	}
	return k, nil
}

// asciiCase applies a case mapping to an ASCII string, and gives "" for any other: Unicode case mapping folds
// some letters into ASCII ("ſ" upper-cases to "S"), which would make two spellings name one target.
func asciiCase(v string, f func(string) string) string {
	for i := range len(v) {
		if v[i] >= 0x80 {
			return ""
		}
	}
	return f(v)
}

// teamOf returns the team key of a canonical identifier, or "".
func teamOf(identifier string) string {
	m := identifierRE.FindStringSubmatch(identifier)
	if m == nil {
		return ""
	}
	return m[1]
}

// issueRuleFields is the computed target team of an op that addresses an issue.
func issueRuleFields(issue string) map[string][]string {
	if t := teamOf(issue); t != "" {
		return map[string][]string{"team": {t}}
	}
	return nil
}

var (
	teamTargets  = kit.Targets{"team": CanonicalTeam}
	issueTargets = kit.Targets{"issue": CanonicalIssue, "team": CanonicalTeam}
)

// targets returns issueTargets with more id targets.
func targets(idFields ...string) kit.Targets {
	t := kit.Targets{"issue": CanonicalIssue, "team": CanonicalTeam}
	for _, f := range idFields {
		t[f] = CanonicalID
	}
	return t
}
