package fakes

import (
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The GitLab fake's part for the token's user: the user-scoped issue and merge request
// lists, a merge request's head pipeline and conflicts, approvals, the merge, and the account's to-do list.
//
//	GET  /issues, /merge_requests                                        user-scoped lists (scope defaults to created_by_me)
//	GET  /projects/{project}/merge_requests/{iid}/approvals              approval state for the token's user
//	POST /projects/{project}/merge_requests/{iid}/approve                sha optional: 409 when it isn't the head
//	POST /projects/{project}/merge_requests/{iid}/unapprove              404 when the user hasn't approved
//	PUT  /projects/{project}/merge_requests/{iid}/merge                  sha optional: 409 when it isn't the head
//	GET  /todos                                                          the user's to-dos, newest first
//	POST /todos/{id}/mark_as_done
//
// GitLab's semantics as modelled: approving twice, or approving one's own merge request, is 401; a merge of a merge
// request that isn't open, is a draft or has conflicts is 405; a note that mentions @username creates a "mentioned"
// to-do for that member (not for the note's author), and a scripted change that adds reviewers (Data "reviewers":
// [usernames]) or assignees ("assignees") creates "review_requested" or "assigned" to-dos.
// To-dos are marked done as GitLab's to-do service does: a merge request merged or closed resolves its assignees',
// reviewers' and approvers' to-dos on it; a user's own action on an item (commenting, reacting, a label or assignee
// change, approving, closing, merging, a quick action that changes it) resolves that user's to-dos on it; someone
// else closing an issue leaves them pending. A scripted update acts as the account unless it names an "author".

// GLPipeline is a merge request's head pipeline, as the single merge request read embeds it.
type GLPipeline struct {
	ID        int64  `json:"id"`
	IID       int64  `json:"iid"`
	ProjectID int64  `json:"project_id"`
	SHA       string `json:"sha"`
	Ref       string `json:"ref"`
	Status    string `json:"status"`
	Source    string `json:"source"`
	WebURL    string `json:"web_url"`
	CreatedAt string `json:"created_at,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// GLTodo is a to-do item of one user.
type GLTodo struct {
	ID         int64          `json:"id"`
	Project    *GLTodoProject `json:"project"`
	Author     GLUser         `json:"author"`
	ActionName string         `json:"action_name"`
	TargetType string         `json:"target_type"`
	Target     GLIssue        `json:"target"`
	TargetURL  string         `json:"target_url"`
	Body       string         `json:"body"`
	State      string         `json:"state"`
	CreatedAt  string         `json:"created_at"`
	UpdatedAt  string         `json:"updated_at"`

	user int64 // whose to-do it is
}

// GLTodoProject is the project a to-do names.
type GLTodoProject struct {
	ID                int64  `json:"id"`
	Name              string `json:"name"`
	PathWithNamespace string `json:"path_with_namespace"`
}

// Todos returns a copy of a user's to-dos, oldest first.
func (g *GitLab) Todos(username string) []GLTodo {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []GLTodo
	for _, t := range g.todos {
		if t.user == g.users[username].ID {
			out = append(out, *t)
		}
	}
	return out
}

func (g *GitLab) handleUserRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v4/issues", g.auth(g.userItems("issue")))
	mux.HandleFunc("GET /api/v4/merge_requests", g.auth(g.userItems("merge_request")))
	mr := "/api/v4/projects/{project}/merge_requests/{iid}"
	mux.HandleFunc("GET "+mr+"/approvals", g.auth(g.project(g.item("merge_request", g.approvals))))
	mux.HandleFunc("POST "+mr+"/approve", g.auth(g.project(g.item("merge_request", g.approve))))
	mux.HandleFunc("POST "+mr+"/unapprove", g.auth(g.project(g.item("merge_request", g.unapprove))))
	mux.HandleFunc("PUT "+mr+"/merge", g.auth(g.project(g.item("merge_request", g.merge))))
	mux.HandleFunc("GET /api/v4/todos", g.auth(g.listTodos))
	mux.HandleFunc("POST /api/v4/todos/{id}/mark_as_done", g.auth(g.todoDone))
}

// userItems serves the user-scoped lists over every project the user is a member of.
func (g *GitLab) userItems(kind string) func(*glCall) {
	return func(c *glCall) {
		var items []*GLIssue
		for _, id := range sortedKeys(g.projects) {
			ps := g.projects[id]
			if slices.Contains(ps.members, c.user.Username) {
				items = append(items, ps.items...)
			}
		}
		g.serveItems(c, kind, items, "created_by_me")
	}
}

// glInScope applies a list's scope and user filters to an item for the user me.
func glInScope(it *GLIssue, scope string, me int64, users map[string]int64) bool {
	has := func(us []GLUser, id int64) bool {
		return slices.ContainsFunc(us, func(u GLUser) bool { return u.ID == id })
	}
	switch scope {
	case "created_by_me":
		if it.Author.ID != me {
			return false
		}
	case "assigned_to_me":
		if !has(it.Assignees, me) {
			return false
		}
	}
	if id, ok := users["author_id"]; ok && it.Author.ID != id {
		return false
	}
	if id, ok := users["assignee_id"]; ok && !has(it.Assignees, id) {
		return false
	}
	if id, ok := users["reviewer_id"]; ok && !has(it.Reviewers, id) {
		return false
	}
	return true
}

// --- approvals ---

func (g *GitLab) approvalState(c *glCall) map[string]any {
	by := []map[string]any{}
	for _, id := range c.it.approvedBy {
		if u, ok := g.userByID(id); ok {
			by = append(by, map[string]any{"user": u})
		}
	}
	return map[string]any{
		"id": c.it.ID, "iid": c.it.IID, "project_id": c.it.ProjectID, "title": c.it.Title, "state": c.it.State,
		"merge_status": "can_be_merged", "approved": len(c.it.approvedBy) >= c.it.approvalsRequired,
		"approvals_required": c.it.approvalsRequired, "approvals_left": max(c.it.approvalsRequired-len(c.it.approvedBy), 0),
		"approved_by": by, "user_has_approved": slices.Contains(c.it.approvedBy, c.user.ID),
		"user_can_approve": c.it.Author.ID != c.user.ID && !slices.Contains(c.it.approvedBy, c.user.ID) && c.it.State == "opened",
	}
}

func (g *GitLab) approvals(c *glCall) { writeJSON(c.w, http.StatusOK, g.approvalState(c)) }

// shaMismatch answers 409 when the request names a sha that isn't the merge request's head, as GitLab does.
func shaMismatch(c *glCall, sha string) bool {
	if sha != "" && sha != c.it.SHA {
		glError(c.w, http.StatusConflict, "SHA does not match HEAD of source branch: "+sha)
		return true
	}
	return false
}

func (g *GitLab) approve(c *glCall) {
	var in struct {
		SHA string `json:"sha"`
	}
	if !c.writable() || !c.decodeOptional(&in) {
		return
	}
	if c.it.Author.ID == c.user.ID || slices.Contains(c.it.approvedBy, c.user.ID) || c.it.State != "opened" {
		glError(c.w, http.StatusUnauthorized, "401 Unauthorized")
		return
	}
	if shaMismatch(c, in.SHA) {
		return
	}
	c.it.approvedBy = append(c.it.approvedBy, c.user.ID)
	g.resolveTodos(c.it, c.user.ID, g.now())
	g.autoMerge(c.it)
	writeJSON(c.w, http.StatusCreated, g.approvalState(c))
}

// autoMerge merges a merge request set to merge when its pipeline succeeds once it is mergeable: approved, head
// pipeline green, no conflicts, not a draft. The merge is the auto-merge setter's (the author, in the fake).
func (g *GitLab) autoMerge(it *GLIssue) {
	if it.MergeWhenPipelineSucceeds == nil || !*it.MergeWhenPipelineSucceeds || it.State != "opened" || it.Draft ||
		len(it.approvedBy) < it.approvalsRequired || it.HeadPipeline == nil || it.HeadPipeline.Status != "success" ||
		(it.HasConflicts != nil && *it.HasConflicts) {
		return
	}
	at := g.now()
	g.setState(it, "merged", at, it.Author)
	commit := strings.Repeat("d", 40)
	it.MergeCommitSHA, it.UpdatedAt, it.DetailedMergeStatus = &commit, at, "not_open"
}

func (g *GitLab) unapprove(c *glCall) {
	if !c.writable() {
		return
	}
	if !slices.Contains(c.it.approvedBy, c.user.ID) {
		glError(c.w, http.StatusNotFound, "404 Not found")
		return
	}
	c.it.approvedBy = slices.DeleteFunc(c.it.approvedBy, func(id int64) bool { return id == c.user.ID })
	writeJSON(c.w, http.StatusCreated, g.approvalState(c))
}

// --- merge ---

func (g *GitLab) merge(c *glCall) {
	var in struct {
		SHA    string `json:"sha"`
		Squash bool   `json:"squash"`
	}
	if !c.writable() || !c.decodeOptional(&in) {
		return
	}
	if c.it.State != "opened" || c.it.Draft || (c.it.HasConflicts != nil && *c.it.HasConflicts) {
		glError(c.w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		return
	}
	if shaMismatch(c, in.SHA) {
		return
	}
	at := g.now()
	g.setState(c.it, "merged", at, c.user)
	commit := strings.Repeat("c", 40)
	c.it.MergeCommitSHA, c.it.UpdatedAt, c.it.DetailedMergeStatus = &commit, at, "not_open"
	writeJSON(c.w, http.StatusOK, c.it)
}

// decodeOptional decodes a JSON body when there is one (GitLab takes these parameters in the query or the body).
func (c *glCall) decodeOptional(v any) bool {
	if c.r.ContentLength == 0 {
		return true
	}
	return c.decode(v)
}

// --- to-dos ---

// listTodos serves the user's to-dos, newest first: state (pending by default, or done), action, type and
// project_id filters, paged.
func (g *GitLab) listTodos(c *glCall) {
	q := c.r.URL.Query()
	state := q.Get("state")
	if state == "" {
		state = "pending"
	}
	if state != "pending" && state != "done" {
		writeJSON(c.w, http.StatusBadRequest, map[string]string{"error": "state does not have a valid value"})
		return
	}
	out := []GLTodo{}
	for i := len(g.todos) - 1; i >= 0; i-- {
		t := g.todos[i]
		if t.user != c.user.ID || t.State != state {
			continue
		}
		if a := q.Get("action"); a != "" && a != t.ActionName {
			continue
		}
		if ty := q.Get("type"); ty != "" && ty != t.TargetType {
			continue
		}
		if p := q.Get("project_id"); p != "" && (t.Project == nil || strconv.FormatInt(t.Project.ID, 10) != p) {
			continue
		}
		out = append(out, *t)
	}
	writeJSON(c.w, http.StatusOK, glPage(c, out))
}

func (g *GitLab) todoDone(c *glCall) {
	if !c.writable() {
		return
	}
	id, err := strconv.ParseInt(c.r.PathValue("id"), 10, 64)
	i := slices.IndexFunc(g.todos, func(t *GLTodo) bool { return t.ID == id && t.user == c.user.ID })
	if err != nil || i < 0 {
		glError(c.w, http.StatusNotFound, "404 To do Not Found")
		return
	}
	t := g.todos[i]
	if t.State != "done" {
		t.State, t.UpdatedAt = "done", g.now()
	}
	writeJSON(c.w, http.StatusCreated, t)
}

// setState moves an item to state as user by, and marks done the to-dos GitLab resolves with it: a merge request
// merged or closed resolves the pending to-dos on it of its assignees, reviewers and approvers and of by; an issue
// closed resolves only the closer's (someone else closing an issue leaves your to-do pending). The caller holds g.mu.
func (g *GitLab) setState(it *GLIssue, state, at string, by GLUser) {
	glSetState(it, state, at, by)
	if state != "closed" && (state != "merged" || it.Kind != "merge_request") {
		return
	}
	users := []int64{by.ID}
	if it.Kind == "merge_request" {
		for _, u := range slices.Concat(it.Assignees, it.Reviewers) {
			users = append(users, u.ID)
		}
		users = append(users, it.approvedBy...)
	}
	for _, u := range users {
		g.resolveTodos(it, u, at)
	}
}

// resolveTodos marks done user's pending to-dos on an item, as GitLab does when the user acts on it: comments,
// reacts, changes its labels or assignees, approves, closes or merges it. The caller holds g.mu.
func (g *GitLab) resolveTodos(it *GLIssue, user int64, at string) {
	for _, t := range g.todos {
		if t.user == user && t.State == "pending" && t.Target.ID == it.ID {
			t.State, t.UpdatedAt = "done", at
		}
	}
}

// addTodo records a pending to-do for user on an item, as GitLab's to-do service does.
func (g *GitLab) addTodo(ps *glProjectState, it *GLIssue, user, author GLUser, action, body, at string) {
	typ := "Issue"
	if it.Kind == "merge_request" {
		typ = "MergeRequest"
	}
	target := *it
	target.HeadPipeline = nil
	g.nextTodo++
	g.todos = append(g.todos, &GLTodo{ID: g.nextTodo, user: user.ID, Author: author, ActionName: action, TargetType: typ,
		Target: target, TargetURL: it.WebURL, Body: body, State: "pending", CreatedAt: at, UpdatedAt: at,
		Project: &GLTodoProject{ID: ps.project.ID, Name: ps.project.Name, PathWithNamespace: ps.project.PathWithNamespace}})
}

var mentionRE = regexp.MustCompile(`(?:^|[^\w@])@([A-Za-z0-9_.-]+)`)

// mentionTodos adds a "mentioned" to-do for every project member a note mentions, except its author.
func (g *GitLab) mentionTodos(ps *glProjectState, it *GLIssue, body string, author GLUser, at string) {
	seen := map[string]bool{}
	for _, m := range mentionRE.FindAllStringSubmatch(body, -1) {
		name := m[1]
		u, ok := g.users[name]
		if !ok || seen[name] || u.ID == author.ID || !slices.Contains(ps.members, name) {
			continue
		}
		seen[name] = true
		g.addTodo(ps, it, u, author, "mentioned", body, at)
	}
}

// scriptPeople applies a scripted change's reviewers and assignees (usernames) and adds their to-dos. The change's
// author is the account's teammate who makes scripted changes (GitLabAliceID's user).
func (g *GitLab) scriptPeople(ps *glProjectState, it *GLIssue, data map[string]any, at string) {
	by := g.users["alice-dev"]
	for _, f := range []struct{ field, action string }{{"assignees", "assigned"}, {"reviewers", "review_requested"}} {
		field, action := f.field, f.action
		names := strs(data[field])
		if names == nil || (field == "reviewers" && it.Kind != "merge_request") {
			continue
		}
		var us []GLUser
		for _, n := range names {
			u, ok := g.users[n]
			if !ok {
				continue
			}
			us = append(us, u)
			prev := it.Assignees
			if field == "reviewers" {
				prev = it.Reviewers
			}
			if !slices.ContainsFunc(prev, func(p GLUser) bool { return p.ID == u.ID }) && u.ID != by.ID {
				g.addTodo(ps, it, u, by, action, "", at)
			}
		}
		if us == nil {
			us = []GLUser{}
		}
		if field == "reviewers" {
			it.Reviewers = us
		} else {
			it.Assignees = us
		}
	}
}
