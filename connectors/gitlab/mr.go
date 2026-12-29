package gitlab

import (
	"viakelso.com/kelso/connectors/kit"
)

type glMR struct {
	ID                  int64    `json:"id"`
	IID                 int64    `json:"iid"`
	ProjectID           int64    `json:"project_id"`
	Title               string   `json:"title"`
	Description         *string  `json:"description"`
	State               string   `json:"state"`
	Draft               bool     `json:"draft"`
	Author              glUser   `json:"author"`
	Assignees           []glUser `json:"assignees"`
	Reviewers           []glUser `json:"reviewers"`
	Labels              []string `json:"labels"`
	SourceBranch        string   `json:"source_branch"`
	TargetBranch        string   `json:"target_branch"`
	DetailedMergeStatus string   `json:"detailed_merge_status"`
	SHA                 string   `json:"sha"`
	UserNotesCount      int      `json:"user_notes_count"`
	WebURL              string   `json:"web_url"`
	CreatedAt           string   `json:"created_at"`
	UpdatedAt           string   `json:"updated_at"`
	MergedAt            *string  `json:"merged_at"`
	ClosedAt            *string  `json:"closed_at"`
	MergeCommitSHA      *string  `json:"merge_commit_sha"`
	HasConflicts        *bool    `json:"has_conflicts"`
	// MergeWhenPipelineSucceeds is GitLab's auto-merge flag (the API keeps the old name).
	MergeWhenPipelineSucceeds *bool `json:"merge_when_pipeline_succeeds"`
	// HeadPipeline is in GitLab's single merge request answer only, not in its lists.
	HeadPipeline *glPipeline `json:"head_pipeline"`
}

type glPipeline struct {
	ID     int64  `json:"id"`
	SHA    string `json:"sha"`
	Status string `json:"status"`
	WebURL string `json:"web_url"`
}

// Pipeline is a merge request's head pipeline: GitLab's status (created, waiting_for_resource, preparing, pending,
// running, success, failed, canceled, skipped, manual, scheduled) and the commit it ran on.
type Pipeline struct {
	ID     int64  `json:"id"`
	Status string `json:"status"`
	SHA    string `json:"sha"`
	URL    string `json:"url,omitempty"`
}

func projectPipeline(p *glPipeline) *Pipeline {
	if p == nil {
		return nil
	}
	return &Pipeline{ID: p.ID, Status: p.Status, SHA: p.SHA, URL: p.WebURL}
}

// MergeRequest is the projection of a merge request.
type MergeRequest struct {
	ID           int64     `json:"id"`
	IID          int64     `json:"iid"` // the number within the project (!iid)
	ProjectID    int64     `json:"project_id"`
	Title        string    `json:"title"`
	State        string    `json:"state"` // opened, closed, merged or locked
	Draft        bool      `json:"draft,omitempty"`
	Author       string    `json:"author"`
	Labels       []string  `json:"labels"`
	SourceBranch string    `json:"source_branch"`
	TargetBranch string    `json:"target_branch"`
	Notes        int       `json:"notes"`
	Assignees    []UserRef `json:"assignees,omitempty" kelso:"view=standard"`
	Reviewers    []UserRef `json:"reviewers,omitempty" kelso:"view=standard"`
	// MergeStatus is GitLab's detailed merge status (mergeable, conflict, ci_must_pass, not_approved, …).
	MergeStatus string `json:"merge_status,omitempty" kelso:"view=standard"`
	// HasConflicts is whether the source branch conflicts with the target (absent when GitLab doesn't say).
	HasConflicts *bool `json:"has_conflicts,omitempty" kelso:"view=standard"`
	// AutoMerge is whether auto-merge is set (GitLab's merge_when_pipeline_succeeds): the merge request then merges
	// by itself once it is mergeable, so an approval can complete a merge. Absent when GitLab doesn't say.
	AutoMerge *bool `json:"auto_merge,omitempty" kelso:"view=standard"`
	// HeadPipeline is the latest pipeline of the head commit, when there is one.
	HeadPipeline *Pipeline `json:"head_pipeline,omitempty" kelso:"view=standard"`
	Description  string    `json:"description,omitempty" kelso:"view=standard"`
	UpdatedAt    string    `json:"updated_at,omitempty"`
	// SHA is the head commit: what gitlab.mr.approve and gitlab.mr.merge pin.
	SHA            string `json:"sha,omitempty" kelso:"view=standard"`
	MergeCommitSHA string `json:"merge_commit_sha,omitempty" kelso:"view=full"`
	URL            string `json:"url,omitempty" kelso:"view=full"`
	CreatedAt      string `json:"created_at,omitempty" kelso:"view=full"`
	MergedAt       string `json:"merged_at,omitempty" kelso:"view=full"`
	ClosedAt       string `json:"closed_at,omitempty" kelso:"view=full"`
}

func projectMR(m glMR) MergeRequest {
	return MergeRequest{ID: m.ID, IID: m.IID, ProjectID: m.ProjectID, Title: m.Title, State: m.State, Draft: m.Draft,
		Author: m.Author.Username, Labels: labelsOrEmpty(m.Labels), SourceBranch: m.SourceBranch, TargetBranch: m.TargetBranch,
		Notes: m.UserNotesCount, Assignees: userRefs(m.Assignees), Reviewers: userRefs(m.Reviewers),
		MergeStatus: m.DetailedMergeStatus, HasConflicts: m.HasConflicts, AutoMerge: m.MergeWhenPipelineSucceeds,
		HeadPipeline: projectPipeline(m.HeadPipeline),
		Description:  deref(m.Description), UpdatedAt: m.UpdatedAt, SHA: m.SHA, MergeCommitSHA: deref(m.MergeCommitSHA),
		URL: m.WebURL, CreatedAt: m.CreatedAt, MergedAt: deref(m.MergedAt), ClosedAt: deref(m.ClosedAt)}
}

// MRSummary is one merge request of a list, and the item of a merge request event.
type MRSummary struct {
	ID           int64     `json:"id"`
	IID          int64     `json:"iid"`
	ProjectID    int64     `json:"project_id"`
	Title        string    `json:"title"`
	State        string    `json:"state"`
	Draft        bool      `json:"draft,omitempty"`
	Author       string    `json:"author"`
	Labels       []string  `json:"labels"`
	SourceBranch string    `json:"source_branch"`
	TargetBranch string    `json:"target_branch"`
	Notes        int       `json:"notes"`
	Assignees    []UserRef `json:"assignees,omitempty" kelso:"view=standard"`
	Reviewers    []UserRef `json:"reviewers,omitempty" kelso:"view=standard"`
	UpdatedAt    string    `json:"updated_at,omitempty" kelso:"view=standard"`
	MergeStatus  string    `json:"merge_status,omitempty" kelso:"view=standard"`
	HasConflicts *bool     `json:"has_conflicts,omitempty" kelso:"view=standard"`
	AutoMerge    *bool     `json:"auto_merge,omitempty" kelso:"view=standard"`
	SHA          string    `json:"sha,omitempty" kelso:"view=standard"`
	Description  string    `json:"description,omitempty" kelso:"view=full"`
	URL          string    `json:"url,omitempty" kelso:"view=full"`
}

func summarizeMR(r glMR) MRSummary {
	m := projectMR(r)
	return MRSummary{ID: m.ID, IID: m.IID, ProjectID: m.ProjectID, Title: m.Title, State: m.State, Draft: m.Draft,
		Author: m.Author, Labels: m.Labels, SourceBranch: m.SourceBranch, TargetBranch: m.TargetBranch, Notes: m.Notes,
		Assignees: m.Assignees, Reviewers: m.Reviewers, UpdatedAt: m.UpdatedAt, MergeStatus: m.MergeStatus,
		HasConflicts: m.HasConflicts, AutoMerge: m.AutoMerge, SHA: m.SHA, Description: m.Description, URL: m.URL}
}

// --- gitlab.mr.list ---

// MRListIn lists merge requests: a project's, or across projects those the account is involved in.
type MRListIn struct {
	kit.PageInput
	ListScope
	kit.View
	State       string   `json:"state,omitempty" kelso:"summary" doc:"opened (default), closed, merged, locked or all." jsonschema:"enum=opened|closed|merged|locked|all"`
	Labels      []string `json:"labels,omitempty" kelso:"summary" doc:"Only merge requests with all of these labels (no commas or control characters), at most the connection's max_items." jsonschema:"minLength=1,maxLength=255,pattern=^[^\\x2C\\x00-\\x1f\\x7f]+$"`
	Search      string   `json:"search,omitempty" kelso:"summary_safe" doc:"Only merge requests whose title or description contains this text." jsonschema:"maxLength=200"`
	OrderBy     string   `json:"order_by,omitempty" kelso:"summary" doc:"Sort by created_at (default) or updated_at, newest first." jsonschema:"enum=created_at|updated_at"`
	Involvement string   `json:"involvement,omitempty" kelso:"summary" doc:"Only merge requests the account is involved in: assignee, reviewer (its review is requested) or author. Required without a project." jsonschema:"enum=assignee|reviewer|author"`
	// Account is the reviewer's user id that involvement reviewer sends (GitLab's reviewer_id): the connection's
	// account. It exists so a watch's canonical arguments carry it; any other value is refused.
	Account int64 `json:"account,omitempty" kelso:"summary" doc:"The connection's account (numeric user id), for involvement reviewer; filled from the connection when empty, and refused if it names another user." jsonschema:"minimum=1,maximum=9007199254740991"`
}

// MRList lists merge requests, newest first: a project's (project), or across every project the account can see
// those it is involved in (involvement without a project: GitLab's /merge_requests with scope assigned_to_me,
// created_by_me, or all with reviewer_id = the account), or a project's filtered by the involvement. A list without
// a project has no project target, so a policy rule that allows by targets.project doesn't allow it; every item
// names its project for the content scope.
var MRList = kit.Op[MRListIn, kit.Page[MRSummary]]{
	ID: "gitlab.mr.list", Version: 1, Title: "List merge requests",
	Summary: "List GitLab merge requests (project {project}, involvement {involvement})",
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in MRListIn) (kit.Page[MRSummary], error) {
		if err := checkItems(ctx, "labels", len(in.Labels)); err != nil {
			return kit.Page[MRSummary]{}, err
		}
		path, scope, err := in.listScope(ctx, mrKind, in.Involvement, in.Account)
		if err != nil {
			return kit.Page[MRSummary]{}, err
		}
		state := in.State
		if state == "" {
			state = "opened"
		}
		opts := append(pageQuery(in.PageInput, 20), scope...)
		opts = append(opts, kit.QueryIf("labels", joinLabels(in.Labels)),
			kit.QueryIf("search", in.Search), kit.QueryIf("order_by", in.OrderBy), kit.Query("sort", "desc"))
		if state != "all" {
			opts = append(opts, kit.Query("state", state))
		}
		raw, next, err := list[glMR](ctx, ctx.Request("GET", path, opts...))
		if err != nil {
			return kit.Page[MRSummary]{}, err
		}
		page := kit.Page[MRSummary]{Items: make([]MRSummary, 0, len(raw)), Next: next, Complete: true}
		for _, r := range raw {
			if in.Project != 0 && r.ProjectID != in.Project {
				page.Withhold() // defence in depth: the path names the project; withheld if it ever does not
				continue
			}
			page.Items = append(page.Items, summarizeMR(r))
		}
		return page, nil
	},
}

// --- gitlab.mr.get ---

// MRGet reads one merge request.
var MRGet = kit.Op[ItemIn, MergeRequest]{
	ID: "gitlab.mr.get", Version: 1, Title: "Get a merge request", Summary: "Read merge request !{iid} of GitLab project {project}",
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in ItemIn) (MergeRequest, error) {
		var m glMR
		if err := do(ctx, ctx.Request("GET", "/projects/{project}/merge_requests/{iid}", in.path()), &m); err != nil {
			return MergeRequest{}, err
		}
		return projectMR(m), nil
	},
}

// --- writes on merge requests (writes.go builds them) ---

// MRClose closes a merge request without merging it.
var MRClose = stateOp(mrKind, "gitlab.mr.close", "Close a merge request", "close", projectMR)

// MRReopen reopens a closed merge request.
var MRReopen = stateOp(mrKind, "gitlab.mr.reopen", "Reopen a merge request", "reopen", projectMR)

// MRLabelsUpdate adds and removes labels of a merge request.
var MRLabelsUpdate = labelsOp(mrKind, "gitlab.mr.labels.update", "Change a merge request's labels", projectMR)

// MRAssigneesUpdate sets the assignees of a merge request.
var MRAssigneesUpdate = assigneesOp(mrKind, "gitlab.mr.assignees.update", "Set a merge request's assignees", projectMR)

// MRReact awards an emoji to a merge request.
var MRReact = reactOp(mrKind, "gitlab.mr.react", "React to a merge request")
