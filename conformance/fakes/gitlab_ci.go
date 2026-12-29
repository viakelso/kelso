package fakes

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// The GitLab fake's CI and hierarchy reads: a merge request's pipelines, a pipeline's jobs, and
// the work item hierarchy through GraphQL. Answers have GitLab's recorded shapes, extra fields included (a job's user
// and commit, a pipeline's source), so the connector's projections are tested against what GitLab sends.
//
//	GET  /api/v4/projects/{project}/merge_requests/{iid}/pipelines   newest first, paged
//	GET  /api/v4/projects/{project}/pipelines/{pipeline}/jobs        id descending, scope[] and include_retried, paged
//	POST /api/graphql                                                the connector's KelsoWorkItemChildren and
//	                                                                 KelsoWorkItemParent documents (by operationName)
//
// GraphQL as modelled: projects(ids:) answers no node for a project the user isn't a member of, workItems(iid:) none
// for an iid that is no issue or work item of the project (a merge request's iid included), errors come with status
// 200, and children page by an opaque cursor. Work items beyond the REST issues (tasks, a group's epic) live in the
// hierarchy only, so the REST lists don't change.

// GLJob is a job of a pipeline, as GitLab's job list answers it.
type GLJob struct {
	ID            int64          `json:"id"`
	Status        string         `json:"status"`
	Stage         string         `json:"stage"`
	Name          string         `json:"name"`
	Ref           string         `json:"ref"`
	Tag           bool           `json:"tag"`
	Coverage      *float64       `json:"coverage"`
	AllowFailure  bool           `json:"allow_failure"`
	CreatedAt     string         `json:"created_at"`
	StartedAt     *string        `json:"started_at"`
	FinishedAt    *string        `json:"finished_at"`
	Duration      *float64       `json:"duration"`
	QueuedDur     *float64       `json:"queued_duration"`
	User          GLUser         `json:"user"`
	Commit        map[string]any `json:"commit"`
	Pipeline      map[string]any `json:"pipeline"`
	FailureReason *string        `json:"failure_reason,omitempty"`
	WebURL        string         `json:"web_url"`
	Artifacts     []any          `json:"artifacts"`
	Runner        *struct{}      `json:"runner"`
	Archived      bool           `json:"archived"`

	retried bool
}

// GLWorkItem is a work item only the hierarchy knows: a task under an issue, or a group's epic.
type GLWorkItem struct {
	ID        int64
	IID       int64
	ProjectID int64 // 0 for a group's work item
	GroupID   int64
	Title     string
	State     string // OPEN or CLOSED
	Type      string
	WebURL    string
	UpdatedAt string
}

// glCIState is the fake's pipelines, jobs and hierarchy.
type glCIState struct {
	pipelines map[int64][]*GLPipeline // merge request id → its pipelines, newest first
	jobs      map[int64][]*GLJob      // pipeline id → its jobs
	extra     []*GLWorkItem           // work items beyond the REST issues
	parent    map[int64]int64         // work item id → its parent's id
	children  map[int64][]int64       // work item id → its children's ids, in order
}

// GitLab fixture ids of the hierarchy: issue GitLabIssuePlain is under the group's epic and has two tasks of its own
// project and one of GitLabAPIProject (withheld by the connector); GitLabIssueClosed has one closed task.
const (
	GitLabGroupID        = 300 // kelso-test
	GitLabEpicID         = 5900
	GitLabTaskOpenIID    = 11 // in GitLabProject, under GitLabIssuePlain
	GitLabTaskClosedIID  = 12
	GitLabTaskDoneIID    = 13   // in GitLabProject, under GitLabIssueClosed (its only child)
	GitLabPipelineHead   = 9001 // the head pipeline of GitLabMROpen
	GitLabPipelineOlder  = 8990
	GitLabPipelineReview = 9101 // the head pipeline of GitLabMRReview (failed)
)

func (g *GitLab) handleCI(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v4/projects/{project}/merge_requests/{iid}/pipelines", g.auth(g.project(g.item("merge_request", g.mrPipelines))))
	mux.HandleFunc("GET /api/v4/projects/{project}/pipelines/{pipeline}/jobs", g.auth(g.project(g.pipelineJobs)))
	mux.HandleFunc("POST /api/graphql", g.auth(g.graphql))
}

func (g *GitLab) mrPipelines(c *glCall) {
	ps := g.ci.pipelines[c.it.ID]
	out := make([]GLPipeline, 0, len(ps))
	for _, p := range ps {
		out = append(out, *p)
	}
	writeJSON(c.w, http.StatusOK, glPage(c, out))
}

func (g *GitLab) pipelineJobs(c *glCall) {
	id, err := strconv.ParseInt(c.r.PathValue("pipeline"), 10, 64)
	js, ok := g.ci.jobs[id]
	if err != nil || !ok || g.pipelineProject(id) != c.ps.project.ID {
		glError(c.w, http.StatusNotFound, "404 Not found")
		return
	}
	q := c.r.URL.Query()
	scopes := q["scope[]"]
	retried := q.Get("include_retried") == "true"
	out := []GLJob{}
	for _, j := range js {
		if j.retried && !retried || len(scopes) > 0 && !slices.Contains(scopes, j.Status) {
			continue
		}
		out = append(out, *j)
	}
	slices.SortFunc(out, func(a, b GLJob) int { return int(b.ID - a.ID) })
	writeJSON(c.w, http.StatusOK, glPage(c, out))
}

// pipelineProject returns the project a pipeline ran in, or 0.
func (g *GitLab) pipelineProject(id int64) int64 {
	for _, ps := range g.ci.pipelines {
		for _, p := range ps {
			if p.ID == id {
				return p.ProjectID
			}
		}
	}
	return 0
}

// --- fixtures ---

func loadGitLabCI(g *GitLab) {
	g.ci = glCIState{pipelines: map[int64][]*GLPipeline{}, jobs: map[int64][]*GLJob{}, parent: map[int64]int64{},
		children: map[int64][]int64{}}
	t := func(day, hour, minute int) string {
		return fmt.Sprintf("2026-01-%02dT%02d:%02d:00.000Z", day, hour, minute)
	}
	s := func(v string) *string { return &v }
	f := func(v float64) *float64 { return &v }
	me := g.users[GitLabUsername]

	open := g.find(GitLabProject, "merge_request", GitLabMROpen)
	review := g.find(GitLabAPIProject, "merge_request", GitLabMRReview)
	pipe := func(p *GLPipeline, created, updated string) *GLPipeline {
		q := *p
		q.CreatedAt, q.UpdatedAt = created, updated
		return &q
	}
	older := &GLPipeline{ID: GitLabPipelineOlder, IID: 11, ProjectID: GitLabProject, SHA: "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
		Ref: "refs/merge-requests/1/head", Status: "failed", Source: "merge_request_event",
		WebURL: "https://" + HostGitLab + "/kelso-test/widgets/-/pipelines/8990"}
	g.ci.pipelines[open.ID] = []*GLPipeline{pipe(open.HeadPipeline, t(13, 14, 0), t(13, 14, 9)), pipe(older, t(12, 9, 0), t(12, 9, 7))}
	g.ci.pipelines[review.ID] = []*GLPipeline{pipe(review.HeadPipeline, t(14, 8, 30), t(14, 8, 52))}

	job := func(id int64, p *GLPipeline, name, stage, status string, allow bool, dur *float64, reason *string, start, end string) *GLJob {
		j := &GLJob{ID: id, Status: status, Stage: stage, Name: name, Ref: p.Ref, AllowFailure: allow, CreatedAt: p.CreatedAt,
			Duration: dur, QueuedDur: f(1.5), User: me, FailureReason: reason, Artifacts: []any{},
			Commit: map[string]any{"id": p.SHA, "short_id": p.SHA[:8], "title": "Add retry to the uploader",
				"author_name": me.Name, "author_email": "tester@example.com"},
			Pipeline: map[string]any{"id": p.ID, "project_id": p.ProjectID, "ref": p.Ref, "sha": p.SHA, "status": p.Status},
			WebURL:   fmt.Sprintf("https://%s/kelso-test/%s/-/jobs/%d", HostGitLab, map[int64]string{GitLabProject: "widgets", GitLabAPIProject: "api"}[p.ProjectID], id)}
		if start != "" {
			j.StartedAt = s(start)
		}
		if end != "" {
			j.FinishedAt = s(end)
		}
		return j
	}
	head := g.ci.pipelines[open.ID][0]
	retried := job(70100, head, "unit", "test", "failed", false, f(12.25), s("script_failure"), t(13, 14, 1), t(13, 14, 2))
	retried.retried = true
	g.ci.jobs[head.ID] = []*GLJob{
		job(70101, head, "build", "build", "success", false, f(42.5), nil, t(13, 14, 0), t(13, 14, 1)),
		retried,
		job(70102, head, "unit", "test", "success", false, f(61), nil, t(13, 14, 3), t(13, 14, 4)),
		job(70103, head, "lint", "test", "failed", true, f(8.75), s("script_failure"), t(13, 14, 1), t(13, 14, 1)),
	}
	g.ci.jobs[older.ID] = []*GLJob{job(69001, g.ci.pipelines[open.ID][1], "build", "build", "failed", false, f(30), s("runner_system_failure"), t(12, 9, 0), t(12, 9, 1))}
	rp := g.ci.pipelines[review.ID][0]
	g.ci.jobs[rp.ID] = []*GLJob{
		job(71001, rp, "build", "build", "success", false, f(40), nil, t(14, 8, 30), t(14, 8, 31)),
		job(71002, rp, "e2e", "test", "failed", false, f(1200.5), s("script_failure"), t(14, 8, 31), t(14, 8, 51)),
		job(71003, rp, "deploy-preview", "deploy", "manual", false, nil, nil, "", ""),
	}

	// The hierarchy: the group's epic over GitLabIssuePlain, which has two tasks and one of another project.
	epic := &GLWorkItem{ID: GitLabEpicID, IID: 3, GroupID: GitLabGroupID, Title: "Q1 reliability", State: "OPEN", Type: "Epic",
		WebURL: "https://" + HostGitLab + "/groups/kelso-test/-/epics/3", UpdatedAt: t(9, 9, 0)}
	task := func(id, project, iid int64, title, state, updated string) *GLWorkItem {
		path := map[int64]string{GitLabProject: "widgets", GitLabAPIProject: "api"}[project]
		return &GLWorkItem{ID: id, IID: iid, ProjectID: project, Title: title, State: state, Type: "Task",
			WebURL: fmt.Sprintf("https://%s/kelso-test/%s/-/work_items/%d", HostGitLab, path, iid), UpdatedAt: updated}
	}
	t1 := task(5011, GitLabProject, GitLabTaskOpenIID, "Reproduce with an empty config", "OPEN", t(12, 10, 0))
	t2 := task(5012, GitLabProject, GitLabTaskClosedIID, "Add a loader test", "CLOSED", t(12, 12, 0))
	t3 := task(5111, GitLabAPIProject, 11, "Check the client's config defaults", "OPEN", t(12, 13, 0))
	t4 := task(5013, GitLabProject, GitLabTaskDoneIID, "Quarantine the flaky test", "CLOSED", t(9, 15, 0))
	g.ci.extra = []*GLWorkItem{epic, t1, t2, t3, t4}
	closed := g.find(GitLabProject, "issue", GitLabIssueClosed)
	g.ci.parent[t4.ID] = closed.ID
	g.ci.children[closed.ID] = []int64{t4.ID}
	plain := g.find(GitLabProject, "issue", GitLabIssuePlain)
	g.ci.parent[plain.ID] = epic.ID
	g.ci.children[epic.ID] = []int64{plain.ID}
	for _, c := range []*GLWorkItem{t1, t2, t3} {
		g.ci.parent[c.ID] = plain.ID
		g.ci.children[plain.ID] = append(g.ci.children[plain.ID], c.ID)
	}
}

// --- GraphQL ---

type glGQLRequest struct {
	Query         string         `json:"query"`
	OperationName string         `json:"operationName"`
	Variables     map[string]any `json:"variables"`
}

func glGQLError(w http.ResponseWriter, msg string) {
	writeJSON(w, http.StatusOK, map[string]any{"errors": []map[string]any{{"message": msg, "locations": []map[string]int{{"line": 1, "column": 1}}}}})
}

func (g *GitLab) graphql(c *glCall) {
	var req glGQLRequest
	if err := json.NewDecoder(c.r.Body).Decode(&req); err != nil {
		writeJSON(c.w, http.StatusBadRequest, map[string]any{"errors": []map[string]string{{"message": "Invalid JSON"}}})
		return
	}
	str := func(k string) string { v, _ := req.Variables[k].(string); return v }
	switch req.OperationName {
	case "KelsoWorkItemChildren", "KelsoWorkItemParent":
	default:
		glGQLError(c.w, "Field 'unknown' doesn't exist on type 'Query'")
		return
	}
	pid, _ := strconv.ParseInt(strings.TrimPrefix(str("project"), "gid://gitlab/Project/"), 10, 64)
	ps := g.projects[pid]
	project := map[string]any{"nodes": []any{}}
	if ps != nil && slices.Contains(ps.members, c.user.Username) {
		node := map[string]any{"id": str("project"), "workItems": map[string]any{"nodes": []any{}}}
		if wi, ok := g.workItem(pid, str("iid")); ok {
			h := map[string]any{"hasParent": false}
			if req.OperationName == "KelsoWorkItemChildren" {
				first := 20
				if n, ok := req.Variables["first"].(float64); ok && n > 0 {
					first = min(int(n), 100)
				}
				h = map[string]any{"children": g.childPage(wi.ID, first, str("after"), c.user.Username)}
			} else if p, ok := g.parentOf(wi.ID, c.user.Username); ok {
				h = map[string]any{"hasParent": true, "parent": p}
			}
			node["workItems"] = map[string]any{"nodes": []any{map[string]any{
				"id": glGID("WorkItem", wi.ID), "iid": strconv.FormatInt(wi.IID, 10),
				// Every widget is answered; the documents select only the hierarchy widget's fields.
				"widgets": []any{map[string]any{}, h, map[string]any{}}}}}
		}
		project["nodes"] = []any{node}
	}
	writeJSON(c.w, http.StatusOK, map[string]any{"data": map[string]any{"projects": project}})
}

func glGID(typ string, id int64) string {
	return "gid://gitlab/" + typ + "/" + strconv.FormatInt(id, 10)
}

// workItem finds a project's issue or work item by iid (merge requests are not work items).
func (g *GitLab) workItem(project int64, iid string) (*GLWorkItem, bool) {
	n, err := strconv.ParseInt(iid, 10, 64)
	if err != nil {
		return nil, false
	}
	if it := g.find(project, "issue", n); it != nil {
		return g.issueWorkItem(it), true
	}
	for _, w := range g.ci.extra {
		if w.ProjectID == project && w.IID == n {
			return w, true
		}
	}
	return nil, false
}

func (g *GitLab) issueWorkItem(it *GLIssue) *GLWorkItem {
	state := "OPEN"
	if it.State == "closed" {
		state = "CLOSED"
	}
	return &GLWorkItem{ID: it.ID, IID: it.IID, ProjectID: it.ProjectID, Title: it.Title, State: state, Type: "Issue",
		WebURL: it.WebURL, UpdatedAt: it.UpdatedAt}
}

// byID returns any work item by id.
func (g *GitLab) byID(id int64) (*GLWorkItem, bool) {
	for _, ps := range g.projects {
		for _, it := range ps.items {
			if it.ID == id && it.Kind == "issue" {
				return g.issueWorkItem(it), true
			}
		}
	}
	for _, w := range g.ci.extra {
		if w.ID == id {
			return w, true
		}
	}
	return nil, false
}

// readable reports whether a user can read a work item: a member of its project, or (a group's) any user.
func (g *GitLab) readable(w *GLWorkItem, user string) bool {
	if w.ProjectID == 0 {
		return true
	}
	ps := g.projects[w.ProjectID]
	return ps != nil && slices.Contains(ps.members, user)
}

func glWorkItemNode(w *GLWorkItem) map[string]any {
	n := map[string]any{"id": glGID("WorkItem", w.ID), "iid": strconv.FormatInt(w.IID, 10), "title": w.Title,
		"state": w.State, "webUrl": w.WebURL, "updatedAt": w.UpdatedAt, "workItemType": map[string]string{"name": w.Type},
		"project": nil, "namespace": map[string]string{"id": glGID("Group", w.GroupID)}}
	if w.ProjectID != 0 {
		n["project"] = map[string]string{"id": glGID("Project", w.ProjectID)}
		n["namespace"] = map[string]string{"id": glGID("Namespaces::ProjectNamespace", 1000+w.ProjectID)}
	}
	return n
}

// childPage answers a page of a work item's children the user can read, after an opaque cursor.
func (g *GitLab) childPage(id int64, first int, after, user string) map[string]any {
	var all []*GLWorkItem
	for _, cid := range g.ci.children[id] {
		if w, ok := g.byID(cid); ok && g.readable(w, user) {
			all = append(all, w)
		}
	}
	start := 0
	if after != "" {
		b, err := base64.RawURLEncoding.DecodeString(after)
		var cur struct {
			ID string `json:"id"`
		}
		if err == nil && json.Unmarshal(b, &cur) == nil {
			for i, w := range all {
				if strconv.FormatInt(w.ID, 10) == cur.ID {
					start = i + 1
				}
			}
		}
	}
	end := min(start+first, len(all))
	nodes := []any{}
	cursor := ""
	for _, w := range all[start:end] {
		nodes = append(nodes, glWorkItemNode(w))
		cursor = base64.RawURLEncoding.EncodeToString([]byte(`{"id":"` + strconv.FormatInt(w.ID, 10) + `"}`))
	}
	var endCursor any
	if cursor != "" {
		endCursor = cursor
	}
	return map[string]any{"nodes": nodes, "pageInfo": map[string]any{"hasNextPage": end < len(all), "endCursor": endCursor}}
}

// parentOf answers a work item's parent if the user can read it (GitLab answers null otherwise).
func (g *GitLab) parentOf(id int64, user string) (map[string]any, bool) {
	pid, ok := g.ci.parent[id]
	if !ok {
		return nil, false
	}
	p, ok := g.byID(pid)
	if !ok || !g.readable(p, user) {
		return nil, false
	}
	return glWorkItemNode(p), true
}
