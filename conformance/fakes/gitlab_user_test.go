package fakes_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
)

// list GETs a JSON list from the GitLab fake with the api token.
func (c *caller) glList(path string) []map[string]any {
	c.t.Helper()
	status, _, body := c.do("GET", glAPI+path, fakes.GitLabToken, nil)
	var out []map[string]any
	if status != http.StatusOK || json.Unmarshal(body, &out) != nil {
		c.t.Fatalf("GET %s: %d %s", path, status, body)
	}
	return out
}

func iids(items []map[string]any) []float64 {
	var out []float64
	for _, it := range items {
		out = append(out, it["iid"].(float64))
	}
	return out
}

// User-scoped lists: /issues and /merge_requests default to the account's own items (created_by_me), take
// assigned_to_me, and with scope=all filter by reviewer_id across the projects the account is a member of.
func TestGitLabUserLists(t *testing.T) {
	c := newCaller(t)
	for _, tt := range []struct {
		path string
		want int
	}{
		{"/merge_requests?scope=all&reviewer_id=7001&state=opened", 1},
		{"/merge_requests?scope=assigned_to_me&state=opened", 2},
		{"/issues?scope=assigned_to_me&state=opened", 1},
	} {
		got := c.glList(tt.path)
		if len(got) != tt.want {
			t.Errorf("%s: %d items %v, want %d", tt.path, len(got), iids(got), tt.want)
		}
		for _, it := range got {
			if _, ok := it["head_pipeline"]; ok {
				t.Errorf("%s: a list carries head_pipeline", tt.path)
			}
		}
	}
	// Created by the account (the default scope): none of the api project's items, which alice-dev wrote.
	for _, it := range c.glList("/merge_requests?state=all") {
		if it["project_id"] != float64(fakes.GitLabProject) {
			t.Errorf("created_by_me lists %v", it)
		}
	}
	// One merge request shows its head pipeline and conflicts.
	_, _, body := c.do("GET", glAPI+"/projects/45/merge_requests/2", fakes.GitLabToken, nil)
	if !strings.Contains(string(body), `"has_conflicts":true`) {
		t.Errorf("conflicts: %s", body)
	}
	_, _, body = c.do("GET", glAPI+"/projects/45/merge_requests/1", fakes.GitLabToken, nil)
	if !strings.Contains(string(body), `"status":"failed"`) {
		t.Errorf("head pipeline: %s", body)
	}
}

// Approvals as GitLab documents them: the author can't approve (401), a sha that isn't the head is 409, a second
// approval is 401, withdrawing an approval that isn't there is 404.
func TestGitLabApprovals(t *testing.T) {
	c := newCaller(t)
	mr := glAPI + "/projects/45/merge_requests/1"
	state := func() map[string]any {
		t.Helper()
		_, _, body := c.do("GET", mr+"/approvals", fakes.GitLabToken, nil)
		var a map[string]any
		_ = json.Unmarshal(body, &a)
		return a
	}
	if a := state(); a["user_can_approve"] != true || a["user_has_approved"] != false || a["approvals_left"] != float64(1) {
		t.Fatalf("before: %v", a)
	}
	if s, _, _ := c.do("POST", glAPI+"/projects/42/merge_requests/1/approve", fakes.GitLabToken, nil); s != http.StatusUnauthorized {
		t.Errorf("the author's approval: %d", s)
	}
	if s, _, b := c.do("POST", mr+"/approve", fakes.GitLabToken, map[string]any{"sha": strings.Repeat("4", 40)}); s != http.StatusConflict {
		t.Errorf("a moved head: %d %s", s, b)
	}
	if s, _, b := c.do("POST", mr+"/approve", fakes.GitLabToken, map[string]any{"sha": fakes.GitLabMRReviewSHA}); s != http.StatusCreated {
		t.Errorf("approve: %d %s", s, b)
	}
	if a := state(); a["user_has_approved"] != true || a["approved"] != true {
		t.Errorf("after: %v", a)
	}
	if s, _, _ := c.do("POST", mr+"/approve", fakes.GitLabToken, nil); s != http.StatusUnauthorized {
		t.Errorf("a second approval: %d", s)
	}
	if s, _, _ := c.do("POST", mr+"/unapprove", fakes.GitLabToken, nil); s != http.StatusCreated && s != http.StatusOK {
		t.Errorf("unapprove: %d", s)
	}
	if s, _, _ := c.do("POST", mr+"/unapprove", fakes.GitLabToken, nil); s != http.StatusNotFound {
		t.Errorf("unapprove again: %d", s)
	}
	if s, _, _ := c.do("POST", mr+"/approve", fakes.GitLabReadToken, nil); s != http.StatusForbidden {
		t.Errorf("read_api approval: %d", s)
	}
}

// The merge: a sha that isn't the head is 409, conflicts are 405, a merged merge request is 405; a merge with the
// head's sha merges and states the merge commit.
func TestGitLabMerge(t *testing.T) {
	c := newCaller(t)
	if s, _, _ := c.do("PUT", glAPI+"/projects/42/merge_requests/1/merge", fakes.GitLabToken, map[string]any{"sha": strings.Repeat("4", 40)}); s != http.StatusConflict {
		t.Errorf("a moved head: %d", s)
	}
	if s, _, _ := c.do("PUT", glAPI+"/projects/45/merge_requests/2/merge", fakes.GitLabToken, nil); s != http.StatusMethodNotAllowed {
		t.Errorf("conflicts: %d", s)
	}
	s, _, body := c.do("PUT", glAPI+"/projects/42/merge_requests/1/merge", fakes.GitLabToken, map[string]any{"sha": fakes.GitLabMROpenSHA})
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	if s != http.StatusOK || m["state"] != "merged" || m["merge_commit_sha"] == nil {
		t.Fatalf("merge: %d %s", s, body)
	}
	if s, _, _ := c.do("PUT", glAPI+"/projects/42/merge_requests/1/merge", fakes.GitLabToken, nil); s != http.StatusMethodNotAllowed {
		t.Errorf("merge again: %d", s)
	}
}

// The to-do list: pending by default, newest first, filtered by state, action, type and project; marking one done is
// 201 and moves it to done; another user's to-do is 404; a mention in a note raises one for the mentioned member.
func TestGitLabTodos(t *testing.T) {
	c := newCaller(t)
	ids := func(path string) []float64 {
		t.Helper()
		var out []float64
		for _, it := range c.glList(path) {
			out = append(out, it["id"].(float64))
		}
		return out
	}
	eq := func(a, b []float64) bool { return jsonEq(a, b) }
	pending, done := []float64{fakes.GitLabTodoReview, fakes.GitLabTodoMention}, []float64{fakes.GitLabTodoDone}
	if got := ids("/todos"); !eq(got, pending) {
		t.Errorf("pending %v", got)
	}
	if got := ids("/todos?state=done"); !eq(got, done) {
		t.Errorf("done %v", got)
	}
	if got := ids("/todos?action=mentioned&type=Issue&project_id=42"); !eq(got, []float64{fakes.GitLabTodoMention}) {
		t.Errorf("filtered %v", got)
	}
	if s, _, _ := c.do("POST", glAPI+"/todos/8002/mark_as_done", fakes.GitLabOtherToken, nil); s != http.StatusNotFound {
		t.Errorf("another user's to-do: %d", s)
	}
	if s, _, b := c.do("POST", glAPI+"/todos/8002/mark_as_done", fakes.GitLabToken, nil); s != http.StatusCreated || !strings.Contains(string(b), `"state":"done"`) {
		t.Errorf("mark as done: %d %s", s, b)
	}
	if got := ids("/todos"); !eq(got, []float64{fakes.GitLabTodoReview}) {
		t.Errorf("after: %v", got)
	}
	// alice-dev mentions the account in a note: a new pending to-do, by alice-dev.
	gl := c.env.GitLab
	gl.Script.At(fakes.Change{At: gl.Script.Clock().Now(), Kind: fakes.ChangeComment, Target: "42", ID: "1",
		Data: map[string]any{"body": "@" + fakes.GitLabUsername + " ping", "author": "alice-dev"}})
	got := c.glList("/todos")
	if len(got) != 2 || got[0]["action_name"] != "mentioned" || got[0]["author"].(map[string]any)["username"] != "alice-dev" {
		t.Errorf("mention: %v", got)
	}
}

// To-dos resolve as GitLab's do: someone else closing an issue leaves the account's to-do pending, the account's
// own comment, reaction or close resolves it, and a merge request merged by someone else resolves its reviewer's.
func TestGitLabTodosResolve(t *testing.T) {
	c := newCaller(t)
	gl := c.env.GitLab
	script := func(kind fakes.ChangeKind, project, iid string, data map[string]any) {
		t.Helper()
		gl.Script.At(fakes.Change{At: gl.Script.Clock().Now(), Kind: kind, Target: project, ID: iid, Data: data})
	}
	state := func(id int64) string {
		t.Helper()
		for _, td := range gl.Todos(fakes.GitLabUsername) {
			if td.ID == id {
				return td.State
			}
		}
		t.Fatalf("no to-do %d", id)
		return ""
	}
	last := func() int64 { t.Helper(); ts := gl.Todos(fakes.GitLabUsername); return ts[len(ts)-1].ID }
	do := func(method, path string, body any, want int) {
		t.Helper()
		if s, _, b := c.do(method, glAPI+path, fakes.GitLabToken, body); s != want {
			t.Fatalf("%s %s: %d %s", method, path, s, b)
		}
	}

	// alice-dev closes the issue the account was mentioned on: the to-do stays pending; the account's comment
	// after the reopen resolves it.
	script(fakes.ChangeUpdate, "42", "2", map[string]any{"state": "closed", "author": "alice-dev"})
	if it, _ := gl.Item(42, "issue", 2); it.ClosedBy == nil || it.ClosedBy.Username != "alice-dev" || state(fakes.GitLabTodoMention) != "pending" {
		t.Fatalf("closed by someone else: closed_by %v, to-do %s", it.ClosedBy, state(fakes.GitLabTodoMention))
	}
	script(fakes.ChangeUpdate, "42", "2", map[string]any{"state": "opened", "author": "alice-dev"})
	do("POST", "/projects/42/issues/2/notes", map[string]any{"body": "on it"}, http.StatusCreated)
	if s := state(fakes.GitLabTodoMention); s != "done" {
		t.Errorf("after the account's comment: %s", s)
	}

	// A mention by alice-dev, resolved by the account's reaction.
	script(fakes.ChangeComment, "42", "1", map[string]any{"body": "@" + fakes.GitLabUsername + " ping", "author": "alice-dev"})
	mention := last()
	do("POST", "/projects/42/issues/1/award_emoji", map[string]any{"name": "thumbsup"}, http.StatusCreated)
	if s := state(mention); s != "done" {
		t.Errorf("after the account's reaction: %s", s)
	}

	// An assignment, resolved by the account closing the issue; a scripted close as the account does the same.
	script(fakes.ChangeCreate, "42", "60", map[string]any{"type": "issue", "title": "Assigned", "assignees": []any{fakes.GitLabUsername}})
	assigned := last()
	if s := state(assigned); s != "pending" {
		t.Fatalf("assigned: %s", s)
	}
	do("PUT", "/projects/42/issues/60", map[string]any{"state_event": "close"}, http.StatusOK)
	if s := state(assigned); s != "done" {
		t.Errorf("after the account's close: %s", s)
	}
	script(fakes.ChangeCreate, "42", "61", map[string]any{"type": "issue", "title": "Assigned too", "assignees": []any{fakes.GitLabUsername}})
	assigned = last()
	script(fakes.ChangeUpdate, "42", "61", map[string]any{"state": "closed"})
	if s := state(assigned); s != "done" {
		t.Errorf("after a scripted close as the account: %s", s)
	}

	// alice-dev merges the merge request the account reviews: the review request is done.
	if s := state(fakes.GitLabTodoReview); s != "pending" {
		t.Fatalf("review: %s", s)
	}
	script(fakes.ChangeUpdate, "45", "1", map[string]any{"type": "merge_request", "state": "merged", "author": "alice-dev"})
	if s := state(fakes.GitLabTodoReview); s != "done" {
		t.Errorf("after the merge: %s", s)
	}
}

func jsonEq(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// Auto-merge: a merge request set to merge when its pipeline succeeds merges on the approval that completes its
// rules once the pipeline is green; with the pipeline failed, the same approval leaves it open.
func TestGitLabAutoMerge(t *testing.T) {
	c := newCaller(t)
	mr := glAPI + "/projects/45/merge_requests/1"
	state := func() map[string]any {
		t.Helper()
		_, _, body := c.do("GET", mr, fakes.GitLabToken, nil)
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		return m
	}
	if m := state(); m["merge_when_pipeline_succeeds"] != true || m["state"] != "opened" {
		t.Fatalf("fixture: %v", m)
	}
	approve := map[string]any{"sha": fakes.GitLabMRReviewSHA}
	if s, _, _ := c.do("POST", mr+"/approve", fakes.GitLabToken, approve); s != http.StatusCreated {
		t.Fatalf("approve: %d", s)
	}
	if m := state(); m["state"] != "opened" {
		t.Errorf("merged with a failed pipeline: %v", m["state"])
	}
	c.do("POST", mr+"/unapprove", fakes.GitLabToken, nil)
	gl := c.env.GitLab
	gl.Script.At(fakes.Change{At: gl.Script.Clock().Now(), Kind: fakes.ChangeUpdate, Target: "45", ID: "1",
		Data: map[string]any{"type": "merge_request", "pipeline": "success"}})
	if s, _, _ := c.do("POST", mr+"/approve", fakes.GitLabToken, approve); s != http.StatusCreated {
		t.Fatalf("approve: %d", s)
	}
	if m := state(); m["state"] != "merged" || m["merge_commit_sha"] == nil {
		t.Errorf("the approval didn't complete the auto-merge: %v %v", m["state"], m["merge_commit_sha"])
	}
}
