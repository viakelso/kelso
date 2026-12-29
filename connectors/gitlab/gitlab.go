// Package gitlab is the GitLab connector's Go side (09 Connectors): typed ops on connectors/kit over the GitLab REST
// API (v4), and its watch kinds (23 Events and watches). Its manifest is api/manifests/gitlab/v1.yaml; the gateway
// and the broker load the generated JSON from there, and the broker enforces its routes and fence without trusting
// this code.
//
// Ops:
//
//	gitlab.user.get                 the account the token belongs to
//	gitlab.project.list, .get       projects
//	gitlab.issue.list, .get         issues (of a project, or the account's across its projects by involvement)
//	gitlab.issue.create             open an issue (1.12.0)
//	gitlab.issue.close, .reopen     close or reopen an issue
//	gitlab.issue.labels.update      add or remove an issue's labels
//	gitlab.issue.assignees.update   set an issue's assignees
//	gitlab.issue.react              award an emoji to an issue
//	gitlab.issue.note.list, .create the notes (comments) of an issue; add one
//	gitlab.mr.list, .get            merge requests (likewise; .get with the head pipeline and conflicts)
//	gitlab.mr.close, .reopen, gitlab.mr.labels.update, gitlab.mr.assignees.update, gitlab.mr.react
//	gitlab.mr.note.list, .create    the notes of a merge request; add one
//	gitlab.note.list                the newest notes on a project's issues and merge requests
//	gitlab.mr.approvals.get         a merge request's approval state
//	gitlab.mr.approve, .unapprove   approve a merge request at its reviewed head, or withdraw the approval
//	gitlab.mr.merge                 merge a merge request at its reviewed head
//	gitlab.todo.list, .done         the account's to-dos; mark one done
//	gitlab.mr.pipeline.list         the pipelines of a merge request (1.7.0)
//	gitlab.pipeline.job.list        the jobs of a pipeline: name, stage, status, duration, allow_failure (1.7.0)
//	gitlab.issue.children.list      an issue's child work items, with progress (1.7.0, GraphQL)
//	gitlab.issue.parent.get         an issue's parent work item, by ids (1.7.0, GraphQL)
//	gitlab.mr.closing_issue.list    the issues a merge request closes when it merges (1.8.0)
//
// Watch kinds (Watches): gitlab.issue.changed, gitlab.mr.changed, gitlab.note.created and gitlab.todo.changed; see
// watch.go.
//
// Projects are named by their numeric id, the input field project, which is also the policy target and the
// manifest's partition field. GitLab accepts a URL-encoded path ("group%2Fproject") in place of the id, but a path
// changes when a project is renamed or transferred, so a rule written for it would match another project or none
// (09 Initial connectors: numeric project ids as canonical targets). The canonicaliser (CanonicalProject) accepts
// only ids; a path is unresolved, so policy authors write rules with the id the project's overview page shows.
// Issues and merge requests are named by their per-project iid, as in GitLab's URLs.
//
// Writes. Close, reopen, labels and assignees each send one PUT to the issue or merge request with a fixed body
// shape (state_event, add_labels and remove_labels, assignee_ids); their manifest ops share the route, and wire
// single binds the exact request, so an approval for one can't send another's change. They are natural-idempotent:
// repeating a close, a label change or an assignment leaves the same state. New issues and notes are at_most_once: a failure after
// the request left is unknown_outcome at the gateway, never retried. An award emoji can't be awarded twice by one
// user (GitLab refuses the second), so a retried reaction can't duplicate; the refusal is a conflict.
//
// Op code never sees a credential and has no HTTP client: every request goes through kit.Ctx. Service errors come
// back as *kit.Error, refined for GitLab's own shapes by ErrorFor; messages are the kit's capped and scrubbed service
// text, never request or response bodies.
//
// # Tests
//
// The tests cover the behaviour the design states (09, 23): the catalog with risks, effects and idempotency
// (TestCatalog), error classes (TestErrorFor, FuzzErrorFor), numeric project ids as targets (the conformance
// aliases, TestCanonicalProject), previews that write nothing (TestPreviewsWriteNothing), writes that reach the
// fake (TestWritesReachTheFake), and the golden cases of TestConformance for every op's requests and projections.
// The normalisers' golden tests on fixture pages (TestNormalizeGolden) and the change script driven through the
// fake (TestWatchAgainstFake) cover the watch kinds.
//
// Not in this version: OAuth sign-in (see the manifest), groups and group-level issue lists, epics, milestones,
// pipelines other than a merge request's, job logs, hierarchy writes, discussions and threaded replies, note edit and delete,
// merge options beyond squash (auto-merge, commit messages, removing the source branch), and instances served below
// a path.
package gitlab

import (
	"errors"
	"strconv"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// ID is the connector id; Major its manifest major version.
const (
	ID    = "gitlab"
	Major = 1
)

// Connector returns the GitLab connector's Go side.
func Connector() kit.Connector {
	return kit.Connector{ID: ID, Major: Major, Ops: Ops(), Watches: Watches()}
}

// Ops returns every op of the connector, in catalog order.
func Ops() []kit.AnyOp {
	return []kit.AnyOp{
		UserGet,
		ProjectList, ProjectGet,
		MemberList, MilestoneGet, // names for field updates (1.10.0, update.go)
		IssueList, IssueGet, IssueCreate, IssueClose, IssueReopen, IssueUpdate, IssueLabelsUpdate, IssueAssigneesUpdate, IssueReact,
		IssueNoteList, IssueNoteCreate,
		MRList, MRGet, MRClose, MRReopen, MRLabelsUpdate, MRAssigneesUpdate, MRReact,
		MRNoteList, MRNoteCreate,
		NoteList,
		MRApprovalsGet, MRApprove, MRUnapprove, MRMerge,
		TodoList, TodoDone,
		MRPipelineList, JobList, // pipelines and jobs (1.7.0, pipeline.go)
		IssueChildren, IssueParentGet, // work item hierarchy over GraphQL (1.7.0, hierarchy.go)
		MRClosingIssueList,                               // the issues a merge request closes (1.8.0, links.go)
		UploadGet, UploadDownload, FileGet, FileDownload, // file downloads (download.go)
		UploadCreate, FilePut, // file uploads (upload.go)
	}
}

// --- inputs shared by ops ---

// ProjectRef names a project by its numeric id. The field is a route placeholder, the policy target and the
// manifest's partition field.
type ProjectRef struct {
	Project int64 `json:"project" kelso:"summary,target" doc:"Numeric project id, as the project's overview page shows it (not its path)." jsonschema:"minimum=1,maximum=9007199254740991"`
}

// path is the request option that fills {project} and the placeholders after it.
func (p ProjectRef) path(more ...any) kit.RequestOption {
	return kit.Path(append([]any{p.Project}, more...)...)
}

// ItemRef names an issue or a merge request by its project and per-project iid.
type ItemRef struct {
	ProjectRef
	IID int64 `json:"iid" kelso:"summary,target" doc:"The issue's or merge request's number within the project (its iid, as in #12 or !12)." jsonschema:"minimum=1,maximum=2147483647"`
}

func (r ItemRef) path() kit.RequestOption { return r.ProjectRef.path(r.IID) }

// --- targets ---

// errBadTarget refuses a target value that is not a numeric project id.
var errBadTarget = errors.New("gitlab: a project target is its numeric id")

// maxProjectID is the largest project id: the input schema's maximum, the largest integer JSON numbers carry exactly.
const maxProjectID = 1<<53 - 1

// CanonicalProject canonicalises a project target: a numeric id, written without leading zeros. A path
// ("group/project") is not resolved: paths change on rename and transfer, ids don't.
func CanonicalProject(_ kit.Ctx, v string) (string, error) {
	n, ok := parseID(v)
	if !ok {
		return "", errBadTarget
	}
	return strconv.FormatInt(n, 10), nil
}

// parseID parses a positive decimal id up to maxProjectID (leading zeros allowed, nothing else: no sign, space or
// path).
func parseID(v string) (int64, bool) {
	t := strings.TrimLeft(v, "0")
	if t == "" || len(t) > 16 || strings.Trim(t, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(t, 10, 64)
	return n, err == nil && n > 0 && n <= maxProjectID
}

// projectTargets canonicalise the targets of ops that take a project.
var projectTargets = kit.Targets{"project": CanonicalProject}

// --- requests ---

// do sends a request and decodes the JSON answer into out (nil discards it); a non-2xx status is ErrorFor's error.
func do(ctx kit.Ctx, req *kit.Request, out any) error {
	resp, err := ctx.DoRaw(req)
	if err != nil {
		return err
	}
	return decode(ctx, resp, out)
}

// decode decodes a DoRaw response; a non-2xx status becomes ErrorFor's *kit.Error.
func decode(ctx kit.Ctx, resp *kit.Response, out any) error {
	if resp != nil && (resp.Status < 200 || resp.Status > 299) {
		return ErrorFor(resp, now(ctx))
	}
	return kit.Decode(ctx, resp, out)
}

// nextPage returns GitLab's next page number from the Link header, or from X-Next-Page when there is no Link (GitLab
// leaves Link out on some instances behind proxies), or "".
func nextPage(resp *kit.Response) string {
	p := ""
	if q, ok := kit.LinkNext(resp.Header); ok {
		p = q.Get("page")
	} else {
		p = resp.Header.Get("X-Next-Page")
	}
	if p == "" || len(p) > 9 || strings.Trim(p, "0123456789") != "" {
		return ""
	}
	return p
}

// pageQuery is the per_page and page query of a list request.
func pageQuery(in kit.PageInput, def int) []kit.RequestOption {
	return []kit.RequestOption{kit.Query("per_page", kit.Limit(in.Limit, def, 100)), kit.QueryIf("page", in.Cursor)}
}

// list sends a list request and decodes a page of raw items, with the next page cursor.
func list[T any](ctx kit.Ctx, req *kit.Request) ([]T, string, error) {
	resp, err := ctx.DoRaw(req)
	if err != nil {
		return nil, "", err
	}
	var raw []T
	if err := decode(ctx, resp, &raw); err != nil {
		return nil, "", err
	}
	return raw, nextPage(resp), nil
}

// --- shared service shapes ---

// glUser is a user as GitLab embeds it in issues, merge requests and notes.
type glUser struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Name     string `json:"name"`
	State    string `json:"state"`
}

// labelsOrEmpty returns labels, never nil.
func labelsOrEmpty(ls []string) []string {
	if ls == nil {
		return []string{}
	}
	return ls
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
