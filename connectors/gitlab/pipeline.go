package gitlab

import (
	"viakelso.com/kelso/connectors/kit"
)

// Pipelines and jobs: the pipelines of a merge request and the jobs of a pipeline.
// A merge request's head pipeline stays on gitlab.mr.get (head_pipeline); these reads list the rest.
//
//	GET /projects/{project}/merge_requests/{iid}/pipelines   List merge request pipelines (docs.gitlab.com/api/merge_requests)
//	GET /projects/{project}/pipelines/{pipeline}/jobs        List pipeline jobs (docs.gitlab.com/api/jobs)
//
// Both lists page with page and per_page, at most 100 a page (GitLab's largest per_page). A job's log is not read:
// GitLab's trace endpoint answers the whole log, with no range or tail, so a tail is a file read of unknown size (25
// Files) rather than a typed read; it is later work (09 GitLab pipelines and jobs).

// --- service shapes ---

type glMRPipeline struct {
	ID        int64  `json:"id"`
	IID       int64  `json:"iid"`
	ProjectID int64  `json:"project_id"`
	SHA       string `json:"sha"`
	Ref       string `json:"ref"`
	Status    string `json:"status"`
	Source    string `json:"source"`
	WebURL    string `json:"web_url"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

type glJob struct {
	ID            int64    `json:"id"`
	Name          string   `json:"name"`
	Stage         string   `json:"stage"`
	Status        string   `json:"status"`
	AllowFailure  bool     `json:"allow_failure"`
	Duration      *float64 `json:"duration"`
	FailureReason *string  `json:"failure_reason"`
	WebURL        string   `json:"web_url"`
	CreatedAt     string   `json:"created_at"`
	StartedAt     *string  `json:"started_at"`
	FinishedAt    *string  `json:"finished_at"`
	Pipeline      struct {
		ID        int64 `json:"id"`
		ProjectID int64 `json:"project_id"`
	} `json:"pipeline"`
}

// --- projections ---

// PipelineSummary is one pipeline of a merge request: GitLab's status (created, waiting_for_resource, preparing,
// pending, running, success, failed, canceled, skipped, manual, scheduled), the commit and ref it ran on, and its
// source (merge_request_event, push, …). A pipeline of a fork's merge request may run in the fork: project_id names
// the project it ran in.
type PipelineSummary struct {
	ID        int64  `json:"id"`
	IID       int64  `json:"iid,omitempty"`
	ProjectID int64  `json:"project_id"`
	Status    string `json:"status"`
	SHA       string `json:"sha"`
	Ref       string `json:"ref,omitempty"`
	Source    string `json:"source,omitempty" kelso:"view=standard"`
	UpdatedAt string `json:"updated_at,omitempty" kelso:"view=standard"`
	URL       string `json:"url,omitempty" kelso:"view=full"`
	CreatedAt string `json:"created_at,omitempty" kelso:"view=full"`
}

func summarizePipeline(p glMRPipeline) PipelineSummary {
	return PipelineSummary{ID: p.ID, IID: p.IID, ProjectID: p.ProjectID, Status: p.Status, SHA: p.SHA, Ref: p.Ref,
		Source: p.Source, UpdatedAt: p.UpdatedAt, URL: p.WebURL, CreatedAt: p.CreatedAt}
}

// Job is one job of a pipeline: its name and stage (from the project's CI configuration), GitLab's status (created,
// pending, running, failed, success, canceled, skipped, waiting_for_resource, manual), whether its failure is allowed
// (allow_failure: a failed job that doesn't fail the pipeline), and its duration in seconds once it has run.
type Job struct {
	ID            int64    `json:"id"`
	PipelineID    int64    `json:"pipeline_id"`
	ProjectID     int64    `json:"project_id"`
	Name          string   `json:"name"`
	Stage         string   `json:"stage"`
	Status        string   `json:"status"`
	AllowFailure  bool     `json:"allow_failure"`
	Duration      *float64 `json:"duration,omitempty"`
	URL           string   `json:"url,omitempty"`
	FailureReason string   `json:"failure_reason,omitempty" kelso:"view=standard"`
	StartedAt     string   `json:"started_at,omitempty" kelso:"view=standard"`
	FinishedAt    string   `json:"finished_at,omitempty" kelso:"view=standard"`
	CreatedAt     string   `json:"created_at,omitempty" kelso:"view=full"`
}

func projectJob(j glJob) Job {
	return Job{ID: j.ID, PipelineID: j.Pipeline.ID, ProjectID: j.Pipeline.ProjectID, Name: j.Name, Stage: j.Stage, Status: j.Status, AllowFailure: j.AllowFailure, Duration: j.Duration,
		URL: j.WebURL, FailureReason: deref(j.FailureReason), StartedAt: deref(j.StartedAt), FinishedAt: deref(j.FinishedAt),
		CreatedAt: j.CreatedAt}
}

// --- gitlab.mr.pipeline.list ---

// MRPipelineListIn lists a merge request's pipelines.
type MRPipelineListIn struct {
	kit.PageInput
	ItemRef
	kit.View
}

// MRPipelineList lists a merge request's pipelines, newest first, as GitLab orders them.
var MRPipelineList = kit.Op[MRPipelineListIn, kit.Page[PipelineSummary]]{
	ID: "gitlab.mr.pipeline.list", Version: 1, Title: "List a merge request's pipelines",
	Summary: "List pipelines of " + mrKind.summary(),
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in MRPipelineListIn) (kit.Page[PipelineSummary], error) {
		opts := append(pageQuery(in.PageInput, 20), in.path())
		raw, next, err := list[glMRPipeline](ctx, ctx.Request("GET", "/projects/{project}/merge_requests/{iid}/pipelines", opts...))
		if err != nil {
			return kit.Page[PipelineSummary]{}, err
		}
		page := kit.Page[PipelineSummary]{Items: make([]PipelineSummary, 0, len(raw)), Next: next, Complete: true}
		for _, p := range raw {
			page.Items = append(page.Items, summarizePipeline(p))
		}
		return page, nil
	},
}

// --- gitlab.pipeline.job.list ---

// PipelineRef names a pipeline by its project and its id (unique on the GitLab host, as the pipeline's URL shows it).
type PipelineRef struct {
	ProjectRef
	Pipeline int64 `json:"pipeline" kelso:"summary" doc:"The pipeline's id, as its URL shows it (/-/pipelines/<id>), not its per-project iid." jsonschema:"minimum=1,maximum=9007199254740991"`
}

// JobListIn lists the jobs of a pipeline.
type JobListIn struct {
	kit.PageInput
	PipelineRef
	kit.View
	Status         []string `json:"status,omitempty" kelso:"summary" doc:"Only jobs in these statuses (GitLab's scope), at most the connection's max_items." jsonschema:"enum=created|pending|running|failed|success|canceled|skipped|waiting_for_resource|manual"`
	IncludeRetried bool     `json:"include_retried,omitempty" kelso:"summary" doc:"Include the earlier runs of retried jobs (GitLab leaves them out by default)."`
}

// JobList lists the jobs of a pipeline, newest first as GitLab orders them (by id, descending). Trigger jobs
// (bridges to downstream pipelines) are not jobs in GitLab's API and aren't listed. A job of another pipeline or
// project in the answer is withheld (defence in depth: the path names both).
var JobList = kit.Op[JobListIn, kit.Page[Job]]{
	ID: "gitlab.pipeline.job.list", Version: 1, Title: "List a pipeline's jobs",
	Summary: "List jobs of pipeline {pipeline} of GitLab project {project}",
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in JobListIn) (kit.Page[Job], error) {
		if err := checkItems(ctx, "status", len(in.Status)); err != nil {
			return kit.Page[Job]{}, err
		}
		opts := append(pageQuery(in.PageInput, 20), in.path(in.Pipeline), kit.QueryIf("include_retried", in.IncludeRetried))
		for _, s := range in.Status {
			opts = append(opts, kit.Query("scope[]", s))
		}
		raw, next, err := list[glJob](ctx, ctx.Request("GET", "/projects/{project}/pipelines/{pipeline}/jobs", opts...))
		if err != nil {
			return kit.Page[Job]{}, err
		}
		page := kit.Page[Job]{Items: make([]Job, 0, len(raw)), Next: next, Complete: true}
		for _, j := range raw {
			if j.Pipeline.ID != in.Pipeline || j.Pipeline.ProjectID != in.Project {
				page.Withhold()
				continue
			}
			page.Items = append(page.Items, projectJob(j))
		}
		return page, nil
	},
}
