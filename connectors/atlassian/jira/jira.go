// Package jira is the Jira surface of the atlassian connector (09 Connectors; 31 Several API surfaces): typed ops
// on connectors/kit and the atlassian.jira.issue.changed watch kind, which
// connectors/atlassian assembles with the Confluence surface. Its manifest is api/manifests/atlassian/v1.yaml; the
// gateway and the broker load the generated JSON from there, and the broker enforces its routes and fence without
// trusting this code.
//
// Ops:
//
//	atlassian.jira.user.get                 the account the credential belongs to (with its time zone)
//	atlassian.jira.user.lookup              a user's display name by id (atlassian 1.2.0, update.go)
//	atlassian.jira.project.list, .get       projects the account can browse
//	atlassian.jira.issue.search             issues of a project, of the account's involvement, by a JQL filter, or a mix
//	atlassian.jira.issue.get                one issue (with its subtasks and, 1.11.0, its parent)
//	atlassian.jira.issue.children.list      an issue's child issues in its project, with progress counts (1.11.0)
//	atlassian.jira.issue.remote_link.list   an issue's remote links: other services' items linked to it (1.12.0)
//	atlassian.jira.issue.comment.list       comments on an issue
//	atlassian.jira.issue.transition.list    the status changes an issue allows now
//	atlassian.jira.issue.create             create an issue (atlassian 1.4.0, create.go)
//	atlassian.jira.issue.comment.create     comment on an issue
//	atlassian.jira.issue.transition         change an issue's status (a transition into a done status closes it)
//	atlassian.jira.issue.assign             assign or unassign an issue
//	atlassian.jira.issue.labels.update      add and remove labels
//	atlassian.jira.issue.field.list, .update  an issue's editable fields, and set them (atlassian 1.2.0, update.go)
//
// # Cloud and Data Center
//
// One connector serves both deployments: the connection's config names the site's host, and every op speaks REST
// API version 2, which both serve with plain-text bodies (Cloud's version 3 would need its document format). Where
// they differ the op picks by the host (Cloud): Jira Cloud sites are <site>.atlassian.net. Cloud searches with
// /search/jql and its nextPageToken, and lists projects through /project/search; Data Center searches with /search
// and startAt, and lists every project at once. Users are named by their accountId on Cloud and by their user name
// on Data Center (User.ID); atlassian.jira.issue.assign takes the same.
//
// # Targets are ids
//
// Keys change: a renamed project renames its key, and a moved issue gets a new key. Ids don't, so the canonical
// targets are ids: targets.project is the project id and targets.issue the issue id, both decimal strings
// (CanonicalProject, CanonicalIssue). Because a canonicaliser can't look anything up before the policy decision,
// the inputs take ids, not keys: atlassian.jira.project.list and atlassian.jira.issue.search return both, so an agent that knows a key
// finds the id first. Every op that touches an issue takes its project id too, and checks that the issue is in that
// project before it returns or writes anything (a not_found otherwise), so a policy on targets.project holds for
// issue ids; atlassian.jira.issue.search adds the project to the JQL and drops any item outside it. A search without a
// project (by the account's involvement or a filter) has no project target, so a rule that allows by
// targets.project doesn't allow it, and every item names its project for the content scope.
//
// The check and the write are two requests, so an issue moved to another project in between would get the write;
// the window is milliseconds and no op moves issues, so it is accepted.
//
// JQL from the caller (atlassian.jira.issue.search's jql) is a filter inside the project, never a replacement for it: it is
// parsed with an allow-list grammar (CheckJQL: listed fields and functions only, none naming another issue, saved
// filter, project or sub-query; no ORDER BY), re-rendered, and wrapped in parentheses after the project clause. So
// the results stay the project's, and the filter's predicates can't ask about another project either; Jira's
// answer to a refused filter is reported as fixed text.
//
// Op code never sees a credential and has no HTTP client: every request goes through kit.Ctx. Service errors come
// back as *kit.Error, refined for Jira's own shapes by ErrorFor; messages are the kit's capped and scrubbed service
// text, never request or response bodies.
//
// # Tests
//
// The tests cover the behaviour the design states (09 Initial connectors: cloud and server variants, key/id
// canonicalisation; 23 Per connector: JQL "updated >=" with a minute overlap, comments via the issue's changelog
// and comment list): the catalog (TestCatalog), the conformance kit on both deployments (TestConformance), the
// project check on every issue op (TestProjectCheck), JQL confinement (TestSearchConfinedToProject, FuzzCheckJQL),
// the transition rules (TestTransition*), errors (TestErrorFor) and the watch kind's normaliser (watch_test.go).
package jira

import (
	"errors"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Surface is the surface of the atlassian connector these ops are on (31 Surfaces): their ids start with
// "atlassian.jira.".
const Surface = "jira"

// CloudSuffix is the host suffix of Atlassian Cloud sites.
const CloudSuffix = ".atlassian.net"

// Watches returns the Jira surface's watch kinds (none where WatchAvailable is false).
func Watches() []kit.WatchKind {
	if WatchAvailable {
		return []kit.WatchKind{IssueChanged{}}
	}
	return nil
}

// Ops returns every op of the Jira surface, in catalog order.
func Ops() []kit.AnyOp {
	return []kit.AnyOp{
		UserGet, UserLookup, // the user lookup names users for field updates (1.2.0, update.go)
		ProjectList, ProjectGet,
		IssueSearch, IssueGet, IssueChildren,
		IssueRemoteLinkList, // links between items (1.12.0, links.go)
		IssueCommentList, IssueTransitionList,
		IssueFieldList,                     // field updates (update.go)
		AttachmentList, AttachmentDownload, // file downloads (download.go)
		AttachmentUpload, // file uploads (upload.go)
		IssueCreate, IssueCommentCreate, IssueTransition, IssueAssign, IssueLabelsUpdate, IssueUpdate,
	}
}

// Cloud reports whether the connection is a Jira Cloud site (its host ends with CloudSuffix); otherwise it is Data
// Center.
func Cloud(c kit.Connection) bool {
	return strings.HasSuffix(strings.ToLower(c.Config["host"]), CloudSuffix)
}

// --- targets ---

// errBadTarget refuses a target value that is not a Jira id.
var errBadTarget = errors.New("jira: not a Jira id")

// maxID bounds an id's digits: Jira ids are 64-bit integers.
const maxID = 18

// canonicalID returns the canonical form of a numeric id: decimal digits without leading zeros. Keys are refused:
// they can't be resolved without a lookup, and they change (the package doc).
func canonicalID(v string) (string, error) {
	t := strings.TrimLeft(v, "0")
	if t == "" || len(v) > 64 || len(t) > maxID || strings.Trim(t, "0123456789") != "" {
		return "", errBadTarget
	}
	return t, nil
}

// CanonicalProject canonicalises a project id ("010000" → "10000").
func CanonicalProject(_ kit.Ctx, v string) (string, error) { return canonicalID(v) }

// CanonicalIssue canonicalises an issue id.
func CanonicalIssue(_ kit.Ctx, v string) (string, error) { return canonicalID(v) }

// --- inputs shared by ops ---

// ProjectRef names a project by id.
type ProjectRef struct {
	Project string `json:"project" kelso:"summary,target" doc:"Project id (numeric, as atlassian.jira.project.list returns it; not the key)." jsonschema:"minLength=1,maxLength=18,pattern=^[1-9][0-9]*$"`
}

// IssueRef names an issue by id within its project.
type IssueRef struct {
	ProjectRef
	Issue string `json:"issue" kelso:"summary,target" doc:"Issue id (numeric, as atlassian.jira.issue.search returns it; not the key)." jsonschema:"minLength=1,maxLength=18,pattern=^[1-9][0-9]*$"`
}

var (
	projectTargets = kit.Targets{"project": CanonicalProject}
	issueTargets   = kit.Targets{"project": CanonicalProject, "issue": CanonicalIssue}
)

// --- requests ---

// request builds a request that asks for JSON.
func request(ctx kit.Ctx, method, path string, opts ...kit.RequestOption) *kit.Request {
	return ctx.Request(method, path, append(opts, kit.Header("Accept", "application/json"))...)
}

// msgOtherProject is the fixed text of the project check: the issue exists but not in the project the caller named.
// It reads like Jira's own not_found, so the caller learns nothing about issues outside the project.
const msgOtherProject = "issue not found in that project"

// issueHead is what the project check reads of an issue.
type issueHead struct {
	ID     string `json:"id"`
	Key    string `json:"key"`
	Fields struct {
		Project  jProject `json:"project"`
		Status   jStatus  `json:"status"`
		Assignee *jUser   `json:"assignee"`
		Labels   []string `json:"labels"`
		Summary  string   `json:"summary"`
	} `json:"fields"`
}

// headFields are the fields the project check asks for.
const headFields = "project,status,assignee,labels,summary"

// checkIssue reads an issue's project, status, assignee and labels and refuses an issue outside ref's project with
// not_found.
func checkIssue(ctx kit.Ctx, ref IssueRef) (issueHead, error) {
	var h issueHead
	err := do(ctx, request(ctx, "GET", "/issue/{issue}", kit.Path(ref.Issue), kit.Query("fields", headFields)), &h)
	if err != nil {
		return issueHead{}, err
	}
	if h.Fields.Project.ID != ref.Project || h.ID != ref.Issue {
		return issueHead{}, &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: msgOtherProject}
	}
	return h, nil
}

// startAt parses a Data Center or comment-list cursor (a startAt offset).
func startAt(cursor string) (int, error) {
	if cursor == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(cursor)
	if err != nil || n < 0 || n > 1_000_000 {
		return 0, kit.ErrCursorInvalid
	}
	return n, nil
}

// nextStart returns the next startAt cursor of an offset page, or "".
func nextStart(start, got, total int, isLast *bool) string {
	if got == 0 || (isLast != nil && *isLast) || (isLast == nil && start+got >= total) {
		return ""
	}
	return strconv.Itoa(start + got)
}

// conflict is a refusal before anything is written (Status 0): the state in Jira doesn't allow the write as asked.
// The message is fixed text.
func conflict(msg string) *kit.Error {
	return &kit.Error{Class: kit.ErrConflict, Message: msg}
}

// invalid is kit's refusal of input the schema can't express, before anything is sent: invalid_input, its reason
// shown to the caller. The reason is fixed text, never an input value.
func invalid(msg string) *kit.CallError {
	return &kit.CallError{Code: problem.InvalidInput, Reason: msg}
}
