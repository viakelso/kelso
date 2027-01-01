package fakes

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/clock"
)

// GitLab fakes the GitLab REST API (v4) subset the gitlab connector uses: the token's
// user, projects, issues, merge requests, their notes and award emoji, and a project's event list. It serves
// HostGitLab under /api/v4. State starts from the fixtures in gitlab_fixtures.go and is mutable per Env.
//
// Its change script (Script) makes scripted changes visible in the API (Script.Apply), on the script's clock:
//
//	{Kind: ChangeCreate,  Target: "42", ID: "7", Data: {"type": "issue"|"merge_request", "title": …}}
//	{Kind: ChangeUpdate,  Target: "42", ID: "7", Data: {"type": …, "title"?, "state"?: "closed"|"opened"|"merged"|"locked", "labels"?: […], "author"?: "alice-dev"}}
//	{Kind: ChangeComment, Target: "42", ID: "7", Data: {"type": …, "body": …, "author"?: username}}
//	{Kind: ChangeDelete,  Target: "42", ID: "7", Data: {"type": …}}
//
// Target is the numeric project id and ID the item's iid; type defaults to "issue". A change for a project or item
// that doesn't exist is ignored. Every write, scripted or through the API, stamps updated_at with the clock's time.
//
// Notes run GitLab's quick actions (gitlab_quick.go): a body with "/close" or "/label ~x" lines changes the item, and
// a body of nothing but commands answers 202 with no note.
type GitLab struct {
	tokens *Tokens
	oauth  *OAuthServer

	mu       sync.Mutex
	users    map[string]GLUser // username → user
	projects map[int64]*glProjectState
	nextID   int64
	requests int
	todos    []*GLTodo            // every user's to-dos, oldest first (gitlab_user.go)
	nextTodo int64                // to-do ids, from 8001 (their own sequence, so the fixtures' other ids stay put)
	commands []GLCommand          // quick actions run, in order (Commands)
	files    glFileState          // repositories and uploads (gitlab_files.go)
	ci       glCIState            // pipelines, jobs and the work item hierarchy (gitlab_ci.go)
	closes   map[int64][]*GLIssue // merge request id → the issues it closes (gitlab_links.go)
	// closesExternal are an external tracker's issues a merge request closes, as GitLab answers them.
	closesExternal map[int64][]map[string]any

	// Script is the change script in front of the API (Env sets it).
	Script *Script
}

// GitLab fixture accounts and tokens.
const (
	ServiceGitLab = "gitlab"

	GitLabUserID      = 7001 // /user .id of GitLabUsername
	GitLabUsername    = "kelso-gl"
	GitLabOtherUserID = 7002 // a second account, for account_mismatch tests
	GitLabOtherUser   = "kelso-gl-other"
)

// GitLab fixture tokens (canaries): the api scope, read_api only, and the other account.
var (
	GitLabToken      = canary.New("gitlab-api")
	GitLabReadToken  = canary.New("gitlab-read")
	GitLabOtherToken = canary.New("gitlab-other")
)

// GitLab scopes the fixtures use.
const (
	GitLabScopeAPI     = "api"
	GitLabScopeReadAPI = "read_api"
)

// GLUser is a user as GitLab embeds it.
type GLUser struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Name     string `json:"name"`
	State    string `json:"state"`
	Bot      bool   `json:"bot,omitempty"`
}

// GLProject is a project.
type GLProject struct {
	ID                int64   `json:"id"`
	Name              string  `json:"name"`
	PathWithNamespace string  `json:"path_with_namespace"`
	Description       *string `json:"description"`
	Visibility        string  `json:"visibility"`
	Archived          bool    `json:"archived"`
	DefaultBranch     string  `json:"default_branch"`
	WebURL            string  `json:"web_url"`
	LastActivityAt    string  `json:"last_activity_at"`
}

// GLIssue is an issue or a merge request (Kind says which; the API shape leaves the other kind's fields out).
type GLIssue struct {
	Kind string `json:"-"` // "issue" or "merge_request"

	ID             int64    `json:"id"`
	IID            int64    `json:"iid"`
	ProjectID      int64    `json:"project_id"`
	Title          string   `json:"title"`
	Description    *string  `json:"description"`
	State          string   `json:"state"`
	Author         GLUser   `json:"author"`
	Assignees      []GLUser `json:"assignees"`
	Labels         []string `json:"labels"`
	UserNotesCount int      `json:"user_notes_count"`
	Confidential   bool     `json:"confidential"`
	WebURL         string   `json:"web_url"`
	CreatedAt      string   `json:"created_at"`
	UpdatedAt      string   `json:"updated_at"`
	ClosedAt       *string  `json:"closed_at"`
	ClosedBy       *GLUser  `json:"closed_by"`
	MovedToID      *int64   `json:"moved_to_id,omitempty"`
	// DueDate (YYYY-MM-DD) and Milestone are issue fields gitlab.issue.update sets; null when unset.
	DueDate   *string      `json:"due_date"`
	Milestone *GLMilestone `json:"milestone"`

	// Merge request fields.
	Draft               bool     `json:"draft,omitempty"`
	Reviewers           []GLUser `json:"reviewers,omitempty"`
	SourceBranch        string   `json:"source_branch,omitempty"`
	TargetBranch        string   `json:"target_branch,omitempty"`
	DetailedMergeStatus string   `json:"detailed_merge_status,omitempty"`
	SHA                 string   `json:"sha,omitempty"`
	MergedAt            *string  `json:"merged_at,omitempty"`
	MergeUser           *GLUser  `json:"merge_user,omitempty"`
	MergeCommitSHA      *string  `json:"merge_commit_sha,omitempty"`
	HasConflicts        *bool    `json:"has_conflicts,omitempty"`
	// MergeWhenPipelineSucceeds is GitLab's auto-merge flag: set, the merge request merges by itself once it is
	// mergeable (approved, pipeline green).
	MergeWhenPipelineSucceeds *bool `json:"merge_when_pipeline_succeeds,omitempty"`
	// HeadPipeline is served only by the single merge request read, as GitLab does (gitlab_user.go).
	HeadPipeline *GLPipeline `json:"head_pipeline,omitempty"`

	approvedBy        []int64 // user ids that approved the merge request
	approvalsRequired int
}

// GLNote is a note.
type GLNote struct {
	ID           int64  `json:"id"`
	Body         string `json:"body"`
	Author       GLUser `json:"author"`
	System       bool   `json:"system"`
	Internal     bool   `json:"internal"`
	NoteableID   int64  `json:"noteable_id"`   //nolint:misspell // GitLab's field name
	NoteableType string `json:"noteable_type"` //nolint:misspell // GitLab's field name
	NoteableIID  int64  `json:"noteable_iid"`  //nolint:misspell // GitLab's field name
	ProjectID    int64  `json:"project_id"`
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
}

// GLEvent is an entry of a project's event list (note events only, which is what the fake records).
type GLEvent struct {
	ID          int64   `json:"id"`
	ProjectID   int64   `json:"project_id"`
	ActionName  string  `json:"action_name"`
	TargetID    int64   `json:"target_id"`
	TargetType  string  `json:"target_type"`
	TargetTitle string  `json:"target_title"`
	AuthorID    int64   `json:"author_id"`
	Author      GLUser  `json:"author"`
	CreatedAt   string  `json:"created_at"`
	Note        *GLNote `json:"note"`
}

// GLAward is an award emoji.
type GLAward struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	User          GLUser `json:"user"`
	CreatedAt     string `json:"created_at"`
	AwardableID   int64  `json:"awardable_id"`
	AwardableType string `json:"awardable_type"`
}

// GLMilestone is a milestone as an issue names it.
type GLMilestone struct {
	ID    int64  `json:"id"`
	IID   int64  `json:"iid"`
	Title string `json:"title"`
}

// GitLabMilestones are the fake's milestones by global id (an issue update's milestone_id names one), all of the
// widgets project (GitLabProject).
var GitLabMilestones = map[int64]GLMilestone{7301: {ID: 7301, IID: 1, Title: "v1.0"}, 7302: {ID: 7302, IID: 2, Title: "v1.1"}}

type glProjectState struct {
	project GLProject
	members []string // usernames with access
	items   []*GLIssue
	notes   map[int64][]GLNote // item id → notes
	awards  map[int64][]GLAward
	events  []GLEvent
}

// HostGitLab is the fake GitLab host: the API is under /api/v4, as on GitLab.com.
const HostGitLab = "gitlab.com"

// GitLabTokenPath is GitLab's OAuth token endpoint.
const GitLabTokenPath = "/oauth/token"

func init() { Hosts = append(Hosts, HostGitLab) }

// newGitLab returns the fake with its fixtures and its change script on clk.
func newGitLab(t *Tokens, o *OAuthServer, clk *clock.Fake) *GitLab {
	g := &GitLab{tokens: t, oauth: o, users: map[string]GLUser{}, projects: map[int64]*glProjectState{}, nextID: 9100000, nextTodo: 8000}
	g.Script = NewScript(clk, g.scriptAuth)
	g.Script.Apply = g.apply
	t.mu.Lock()
	far := time.Now().Add(24 * time.Hour)
	t.m[GitLabToken] = Grant{Service: ServiceGitLab, Account: GitLabUsername, Scopes: []string{GitLabScopeAPI}, Expires: far}
	t.m[GitLabReadToken] = Grant{Service: ServiceGitLab, Account: GitLabUsername, Scopes: []string{GitLabScopeReadAPI}, Expires: far}
	t.m[GitLabOtherToken] = Grant{Service: ServiceGitLab, Account: GitLabOtherUser, Scopes: []string{GitLabScopeAPI}, Expires: far}
	t.mu.Unlock()
	loadGitLabFixtures(g)
	loadGitLabCI(g)
	loadGitLabLinks(g)
	return g
}

// Item returns a copy of an issue's ("issue") or merge request's ("merge_request") current state.
func (g *GitLab) Item(project int64, kind string, iid int64) (GLIssue, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if it := g.find(project, kind, iid); it != nil {
		return *it, true
	}
	return GLIssue{}, false
}

// Notes returns the notes of an issue or merge request.
func (g *GitLab) Notes(project int64, kind string, iid int64) []GLNote {
	g.mu.Lock()
	defer g.mu.Unlock()
	if it := g.find(project, kind, iid); it != nil {
		return slices.Clone(g.projects[project].notes[it.ID])
	}
	return nil
}

// Awards returns the award emoji of an issue or merge request.
func (g *GitLab) Awards(project int64, kind string, iid int64) []GLAward {
	g.mu.Lock()
	defer g.mu.Unlock()
	if it := g.find(project, kind, iid); it != nil {
		return slices.Clone(g.projects[project].awards[it.ID])
	}
	return nil
}

func (g *GitLab) find(project int64, kind string, iid int64) *GLIssue {
	ps := g.projects[project]
	if ps == nil {
		return nil
	}
	for _, it := range ps.items {
		if it.Kind == kind && it.IID == iid {
			return it
		}
	}
	return nil
}

func (g *GitLab) id() int64 { g.nextID++; return g.nextID }

// now is the script clock's time, as GitLab writes it.
func (g *GitLab) now() string { return g.Script.Clock().Now().UTC().Format("2006-01-02T15:04:05.000Z") }

// --- the change script ---

// apply makes one scripted change visible in the API.
func (g *GitLab) apply(c Change) {
	g.mu.Lock()
	defer g.mu.Unlock()
	pid, err1 := strconv.ParseInt(c.Target, 10, 64)
	iid, err2 := strconv.ParseInt(c.ID, 10, 64)
	ps := g.projects[pid]
	if err1 != nil || err2 != nil || ps == nil {
		return
	}
	kind, _ := c.Data["type"].(string)
	if kind == "" {
		kind = "issue"
	}
	at := c.At.UTC().Format("2006-01-02T15:04:05.000Z")
	it := g.find(pid, kind, iid)
	switch c.Kind {
	case ChangeCreate:
		if it != nil {
			return
		}
		title, _ := c.Data["title"].(string)
		it = &GLIssue{Kind: kind, ID: g.id(), IID: iid, ProjectID: pid, Title: title, State: "opened",
			Author: g.users[GitLabUsername], Assignees: []GLUser{}, Labels: []string{}, CreatedAt: at, UpdatedAt: at,
			WebURL: fmt.Sprintf("%s/-/%s/%d", ps.project.WebURL, map[string]string{"issue": "issues", "merge_request": "merge_requests"}[kind], iid)}
		if kind == "merge_request" {
			it.Reviewers, it.SourceBranch, it.TargetBranch, it.DetailedMergeStatus = []GLUser{}, "feature-"+c.ID, "main", "mergeable"
			it.SHA, it.HasConflicts, it.MergeWhenPipelineSucceeds = fmt.Sprintf("%040x", it.ID), new(bool), new(bool)
		}
		g.scriptPeople(ps, it, c.Data, at)
		ps.items = append(ps.items, it)
	case ChangeUpdate:
		if it == nil {
			return
		}
		if t, ok := c.Data["title"].(string); ok {
			it.Title = t
		}
		by := g.users[GitLabUsername] // the change's actor: the account unless the change names an author
		if name, ok := c.Data["author"].(string); ok && g.users[name].ID != 0 {
			by = g.users[name]
		}
		if ls, ok := c.Data["labels"].([]any); ok {
			g.resolveTodos(it, by.ID, at)
			it.Labels = []string{}
			for _, l := range ls {
				if s, ok := l.(string); ok {
					it.Labels = append(it.Labels, s)
				}
			}
		}
		if s, ok := c.Data["state"].(string); ok {
			g.setState(it, s, at, by)
		}
		if s, ok := c.Data["pipeline"].(string); ok && it.HeadPipeline != nil {
			it.HeadPipeline.Status = s // a merge request's head pipeline finishing
		}
		if b, ok := c.Data["auto_merge"].(bool); ok && it.Kind == "merge_request" {
			it.MergeWhenPipelineSucceeds = &b
		}
		g.scriptPeople(ps, it, c.Data, at)
		it.UpdatedAt = at
	case ChangeComment:
		if it == nil {
			return
		}
		body, _ := c.Data["body"].(string)
		author := g.users[GitLabUsername]
		if name, ok := c.Data["author"].(string); ok && g.users[name].ID != 0 {
			author = g.users[name]
		}
		g.addNote(ps, it, body, author, false, false, at)
	case ChangeDelete:
		if it == nil {
			return
		}
		ps.items = slices.DeleteFunc(ps.items, func(x *GLIssue) bool { return x == it })
	}
}

// glSetState moves an item to state at time at.
func glSetState(it *GLIssue, state, at string, by GLUser) {
	switch state {
	case "closed":
		it.ClosedAt, it.ClosedBy = &at, &by
	case "merged":
		it.MergedAt, it.MergeUser = &at, &by
	case "opened":
		it.ClosedAt, it.ClosedBy = nil, nil
	}
	it.State = state
}

// addNote adds a note to an item and records its event.
func (g *GitLab) addNote(ps *glProjectState, it *GLIssue, body string, author GLUser, internal, system bool, at string) GLNote {
	typ := "Issue"
	if it.Kind == "merge_request" {
		typ = "MergeRequest"
	}
	n := GLNote{ID: g.id(), Body: body, Author: author, System: system, Internal: internal, NoteableID: it.ID,
		NoteableType: typ, NoteableIID: it.IID, ProjectID: ps.project.ID, CreatedAt: at, UpdatedAt: at}
	ps.notes[it.ID] = append(ps.notes[it.ID], n)
	it.UpdatedAt = at
	if system {
		return n // GitLab records no "commented on" event for its own notes
	}
	it.UserNotesCount++
	g.resolveTodos(it, author.ID, at) // commenting resolves the author's own to-dos on the item
	g.mentionTodos(ps, it, body, author, at)
	ps.events = append(ps.events, GLEvent{ID: g.id(), ProjectID: ps.project.ID, ActionName: "commented on",
		TargetID: n.ID, TargetType: "Note", TargetTitle: it.Title, AuthorID: author.ID, Author: author, CreatedAt: at, Note: &n})
	return n
}

// --- the API ---

func (g *GitLab) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /oauth/authorize", g.oauth.authorize)
	mux.HandleFunc("POST "+GitLabTokenPath, g.oauth.token)
	mux.HandleFunc("GET /api/v4/user", g.auth(g.getUser))
	mux.HandleFunc("GET /api/v4/personal_access_tokens/self", g.auth(func(c *glCall) {
		writeJSON(c.w, http.StatusOK, map[string]any{"user_id": c.user.ID, "scopes": c.grant.Scopes, "active": true, "revoked": false})
	}))
	mux.HandleFunc("GET /api/v4/projects", g.auth(g.listProjects))
	mux.HandleFunc("GET /api/v4/projects/{project}", g.auth(g.project(g.getProject)))
	mux.HandleFunc("GET /api/v4/projects/{project}/events", g.auth(g.project(g.listEvents)))
	mux.HandleFunc("GET /api/v4/projects/{project}/members/all", g.auth(g.project(g.listMembers)))
	mux.HandleFunc("GET /api/v4/projects/{project}/milestones/{milestone}", g.auth(g.project(g.getMilestone)))
	for _, kind := range []string{"issues", "merge_requests"} {
		k := map[string]string{"issues": "issue", "merge_requests": "merge_request"}[kind]
		base := "/api/v4/projects/{project}/" + kind
		mux.HandleFunc("GET "+base, g.auth(g.project(g.listItems(k))))
		if k == "issue" {
			mux.HandleFunc("POST "+base, g.auth(g.project(g.createIssue)))
		}
		mux.HandleFunc("GET "+base+"/{iid}", g.auth(g.project(g.item(k, g.getItem))))
		mux.HandleFunc("PUT "+base+"/{iid}", g.auth(g.project(g.item(k, g.updateItem))))
		mux.HandleFunc("GET "+base+"/{iid}/notes", g.auth(g.project(g.item(k, g.listNotes))))
		mux.HandleFunc("POST "+base+"/{iid}/notes", g.auth(g.project(g.item(k, g.createNote))))
		mux.HandleFunc("POST "+base+"/{iid}/award_emoji", g.auth(g.project(g.item(k, g.award))))
	}
	g.handleUserRoutes(mux)
	g.fileRoutes(mux)  // gitlab_files.go
	g.handleCI(mux)    // pipelines, jobs and GraphQL (gitlab_ci.go)
	g.handleLinks(mux) // links between items (gitlab_links.go)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { glError(w, http.StatusNotFound, "404 Not Found") })
	return g.Script.Handler(mux)
}

// scriptAuth accepts a request for the change script with any GitLab token the fake issued.
func (g *GitLab) scriptAuth(r *http.Request) bool {
	_, ok := g.tokens.Lookup(ServiceGitLab, bearer(r, "Bearer"))
	return ok
}

type glCall struct {
	w     http.ResponseWriter
	r     *http.Request
	grant Grant
	user  GLUser
	ps    *glProjectState
	it    *GLIssue
}

func glError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"message": msg})
}

func (g *GitLab) auth(next func(*glCall)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := bearer(r, "Bearer")
		if tok == "" {
			tok = r.Header.Get("PRIVATE-TOKEN")
		}
		grant, ok := g.tokens.Lookup(ServiceGitLab, tok)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"message": "401 Unauthorized"})
			return
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		g.requests++
		w.Header().Set("X-Request-Id", fmt.Sprintf("FAKE%08X", g.requests))
		w.Header().Set("RateLimit-Limit", "2000")
		w.Header().Set("RateLimit-Remaining", strconv.Itoa(max(2000-g.requests, 0)))
		next(&glCall{w: w, r: r, grant: grant, user: g.users[grant.Account]})
	}
}

// project resolves {project}: a numeric id the user is a member of. A path ("group%2Fproject") is not served: the
// connector never sends one.
func (g *GitLab) project(next func(*glCall)) func(*glCall) {
	return func(c *glCall) {
		id, err := strconv.ParseInt(c.r.PathValue("project"), 10, 64)
		ps := g.projects[id]
		if err != nil || ps == nil || !slices.Contains(ps.members, c.user.Username) {
			glError(c.w, http.StatusNotFound, "404 Project Not Found")
			return
		}
		c.ps = ps
		next(c)
	}
}

func (g *GitLab) item(kind string, next func(*glCall)) func(*glCall) {
	return func(c *glCall) {
		iid, err := strconv.ParseInt(c.r.PathValue("iid"), 10, 64)
		it := g.find(c.ps.project.ID, kind, iid)
		if err != nil || it == nil {
			name := map[string]string{"issue": "Issue", "merge_request": "Merge Request"}[kind]
			glError(c.w, http.StatusNotFound, "404 "+name+" Not Found")
			return
		}
		c.it = it
		next(c)
	}
}

// writable refuses a write with a read_api token, as GitLab does (403 insufficient_scope).
func (c *glCall) writable() bool {
	if !slices.Contains(c.grant.Scopes, GitLabScopeAPI) {
		writeJSON(c.w, http.StatusForbidden, map[string]string{"error": "insufficient_scope",
			"error_description": "The request requires higher privileges than provided by the access token.", "scope": "api"})
		return false
	}
	return true
}

func (g *GitLab) getUser(c *glCall) { writeJSON(c.w, http.StatusOK, c.user) }

// glPage applies GitLab's per_page/page pagination and sets the Link and X-Next-Page headers.
func glPage[T any](c *glCall, items []T) []T {
	q := c.r.URL.Query()
	per, _ := strconv.Atoi(q.Get("per_page"))
	if per <= 0 {
		per = 20
	}
	per = min(per, 100)
	p, _ := strconv.Atoi(q.Get("page"))
	p = max(p, 1)
	start := min((p-1)*per, len(items))
	end := min(start+per, len(items))
	c.w.Header().Set("X-Page", strconv.Itoa(p))
	c.w.Header().Set("X-Per-Page", strconv.Itoa(per))
	if end < len(items) {
		q.Set("page", strconv.Itoa(p+1))
		q.Set("per_page", strconv.Itoa(per))
		c.w.Header().Set("Link", fmt.Sprintf(`<https://%s%s?%s>; rel="next"`, HostGitLab, c.r.URL.Path, q.Encode()))
		c.w.Header().Set("X-Next-Page", strconv.Itoa(p+1))
	} else {
		c.w.Header().Set("X-Next-Page", "")
	}
	return items[start:end]
}

func (g *GitLab) listProjects(c *glCall) {
	q := c.r.URL.Query()
	out := []GLProject{}
	for _, id := range sortedKeys(g.projects) {
		ps := g.projects[id]
		if !slices.Contains(ps.members, c.user.Username) {
			continue
		}
		if a := q.Get("archived"); a != "" && strconv.FormatBool(ps.project.Archived) != a {
			continue
		}
		if s := strings.ToLower(q.Get("search")); s != "" && !strings.Contains(strings.ToLower(ps.project.PathWithNamespace), s) {
			continue
		}
		out = append(out, ps.project)
	}
	writeJSON(c.w, http.StatusOK, glPage(c, out))
}

func (g *GitLab) getProject(c *glCall) { writeJSON(c.w, http.StatusOK, c.ps.project) }

// listItems serves a project's issues and merge requests with state, labels, search, updated_after, order_by and
// sort, and the scope and user filters of the user-scoped lists (scope defaults to all here).
func (g *GitLab) listItems(kind string) func(*glCall) {
	return func(c *glCall) { g.serveItems(c, kind, c.ps.items, "all") }
}

// serveItems filters, orders and pages items as GitLab's issue and merge request lists do. scope is created_by_me,
// assigned_to_me or all (defScope when absent); assignee_id, author_id and reviewer_id filter by user id.
func (g *GitLab) serveItems(c *glCall, kind string, items []*GLIssue, defScope string) {
	q := c.r.URL.Query()
	scope := strings.ReplaceAll(q.Get("scope"), "-", "_")
	if scope == "" {
		scope = defScope
	}
	if !slices.Contains([]string{"created_by_me", "assigned_to_me", "all"}, scope) {
		writeJSON(c.w, http.StatusBadRequest, map[string]string{"error": "scope does not have a valid value"})
		return
	}
	users := map[string]int64{}
	for _, k := range []string{"assignee_id", "author_id", "reviewer_id"} {
		if v := q.Get(k); v != "" {
			id, err := strconv.ParseInt(v, 10, 64)
			if err != nil || (k == "reviewer_id" && kind != "merge_request") {
				writeJSON(c.w, http.StatusBadRequest, map[string]string{"error": k + " is invalid"})
				return
			}
			users[k] = id
		}
	}
	var after time.Time
	if v := q.Get("updated_after"); v != "" {
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			writeJSON(c.w, http.StatusBadRequest, map[string]string{"error": "updated_after is invalid"})
			return
		}
		after = t
	}
	labels := []string{}
	if v := q.Get("labels"); v != "" {
		labels = strings.Split(v, ",")
	}
	out := []GLIssue{}
	for _, it := range items {
		if it.Kind != kind || (q.Get("state") != "" && q.Get("state") != it.State) {
			continue
		}
		if !glInScope(it, scope, c.user.ID, users) {
			continue
		}
		if !after.IsZero() {
			if u, err := time.Parse(time.RFC3339Nano, it.UpdatedAt); err != nil || u.Before(after) { // inclusive, as GitLab's
				continue
			}
		}
		if s := strings.ToLower(q.Get("search")); s != "" && !strings.Contains(strings.ToLower(it.Title+" "+glDeref(it.Description)), s) {
			continue
		}
		if !glContainsAll(it.Labels, labels) {
			continue
		}
		v := *it
		v.HeadPipeline = nil // only the single merge request read carries it
		out = append(out, v)
	}
	key := func(it GLIssue) string { return it.CreatedAt + fmt.Sprintf("%020d", it.ID) }
	if q.Get("order_by") == "updated_at" {
		key = func(it GLIssue) string { return it.UpdatedAt + fmt.Sprintf("%020d", it.ID) }
	}
	slices.SortStableFunc(out, func(a, b GLIssue) int { return strings.Compare(key(a), key(b)) })
	if q.Get("sort") != "asc" {
		slices.Reverse(out)
	}
	writeJSON(c.w, http.StatusOK, glPage(c, out))
}

func glContainsAll(have, want []string) bool {
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

func glDeref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (g *GitLab) getItem(c *glCall) { writeJSON(c.w, http.StatusOK, c.it) }

func (c *glCall) decode(v any) bool {
	if err := json.NewDecoder(c.r.Body).Decode(v); err != nil {
		writeJSON(c.w, http.StatusBadRequest, map[string]string{"error": "body is not valid JSON"})
		return false
	}
	return true
}

// createIssue answers POST /projects/{project}/issues. As GitLab does, it runs the description's quick actions, and
// leaves out assignees who are not members of the project.
func (g *GitLab) createIssue(c *glCall) {
	var in struct {
		Title       string  `json:"title"`
		Description *string `json:"description"`
		Labels      string  `json:"labels"`
		AssigneeIDs []int64 `json:"assignee_ids"`
	}
	if !c.writable() || !c.decode(&in) {
		return
	}
	if strings.TrimSpace(in.Title) == "" {
		writeJSON(c.w, http.StatusBadRequest, map[string]any{"message": map[string][]string{"title": {"can't be blank"}}})
		return
	}
	at, iid := g.now(), int64(1)
	for _, it := range c.ps.items {
		if it.Kind == "issue" && it.IID >= iid {
			iid = it.IID + 1
		}
	}
	it := &GLIssue{Kind: "issue", ID: g.id(), IID: iid, ProjectID: c.ps.project.ID, Title: in.Title, State: "opened",
		Author: c.user, Assignees: []GLUser{}, Labels: glLabelList(in.Labels), CreatedAt: at, UpdatedAt: at,
		WebURL: fmt.Sprintf("%s/-/issues/%d", c.ps.project.WebURL, iid)}
	for _, id := range in.AssigneeIDs {
		if u, ok := g.userByID(id); ok && slices.Contains(c.ps.members, u.Username) {
			it.Assignees = append(it.Assignees, u)
		}
	}
	c.ps.items = append(c.ps.items, it)
	if in.Description != nil {
		cmds, rest := GitLabQuickActions(*in.Description)
		if len(cmds) == 0 {
			rest = *in.Description
		}
		it.Description = &rest
		g.runCommands(it, cmds, c.user, at)
	}
	writeJSON(c.w, http.StatusCreated, it)
}

// glLabelList is a comma-separated label list as GitLab stores it: trimmed, each name once, sorted.
func glLabelList(s string) []string {
	labels := []string{}
	for _, l := range strings.Split(s, ",") {
		if l = strings.TrimSpace(l); l != "" && !slices.Contains(labels, l) {
			labels = append(labels, l)
		}
	}
	slices.Sort(labels)
	return labels
}

func (g *GitLab) updateItem(c *glCall) {
	var raw map[string]json.RawMessage
	if !c.writable() || !c.decode(&raw) {
		return
	}
	var in struct {
		StateEvent   string   `json:"state_event"`
		AddLabels    *string  `json:"add_labels"`
		RemoveLabels *string  `json:"remove_labels"`
		Labels       *string  `json:"labels"`
		AssigneeIDs  *[]int64 `json:"assignee_ids"`
		Title        *string  `json:"title"`
		Description  *string  `json:"description"`
		DueDate      *string  `json:"due_date"`
		MilestoneID  *int64   `json:"milestone_id"`
		Confidential *bool    `json:"confidential"`
	}
	b, _ := json.Marshal(raw)
	if json.Unmarshal(b, &in) != nil {
		writeJSON(c.w, http.StatusBadRequest, map[string]string{"error": "a parameter is invalid"})
		return
	}
	at := g.now()
	if in.Title != nil {
		if strings.TrimSpace(*in.Title) == "" {
			writeJSON(c.w, http.StatusBadRequest, map[string]string{"error": "title is empty"})
			return
		}
		c.it.Title, c.it.UpdatedAt = *in.Title, at
	}
	if _, ok := raw["description"]; ok {
		d := ""
		if in.Description != nil {
			d = *in.Description
		}
		c.it.Description, c.it.UpdatedAt = &d, at
	}
	if _, ok := raw["due_date"]; ok {
		if in.DueDate != nil && *in.DueDate != "" {
			if _, err := time.Parse(time.DateOnly, *in.DueDate); err != nil {
				writeJSON(c.w, http.StatusBadRequest, map[string]string{"error": "due_date is invalid"})
				return
			}
			c.it.DueDate = in.DueDate
		} else {
			c.it.DueDate = nil
		}
		c.it.UpdatedAt = at
	}
	if in.MilestoneID != nil {
		if *in.MilestoneID == 0 {
			c.it.Milestone = nil
		} else if m, ok := GitLabMilestones[*in.MilestoneID]; ok {
			c.it.Milestone = &m
		} else {
			writeJSON(c.w, http.StatusNotFound, map[string]string{"message": "404 Milestone Not Found"})
			return
		}
		c.it.UpdatedAt = at
	}
	if in.Confidential != nil {
		c.it.Confidential, c.it.UpdatedAt = *in.Confidential, at
	}
	if in.Labels != nil {
		c.it.Labels, c.it.UpdatedAt = glLabelList(*in.Labels), at
	}
	switch in.StateEvent {
	case "":
	case "close":
		if c.it.State == "opened" {
			g.setState(c.it, "closed", at, c.user)
			c.it.UpdatedAt = at
		}
	case "reopen":
		if c.it.State == "closed" {
			glSetState(c.it, "opened", at, c.user)
			c.it.UpdatedAt = at
		}
	default:
		writeJSON(c.w, http.StatusBadRequest, map[string]string{"error": "state_event does not have a valid value"})
		return
	}
	if in.AddLabels != nil || in.RemoveLabels != nil {
		labels := slices.Clone(c.it.Labels)
		if in.AddLabels != nil {
			for _, l := range strings.Split(*in.AddLabels, ",") {
				if l = strings.TrimSpace(l); l != "" && !slices.Contains(labels, l) {
					labels = append(labels, l)
				}
			}
		}
		if in.RemoveLabels != nil {
			for _, l := range strings.Split(*in.RemoveLabels, ",") {
				labels = slices.DeleteFunc(labels, func(x string) bool { return x == strings.TrimSpace(l) })
			}
		}
		slices.Sort(labels)
		if !slices.Equal(labels, c.it.Labels) {
			c.it.Labels, c.it.UpdatedAt = labels, at
			g.resolveTodos(c.it, c.user.ID, at)
		}
	}
	if in.AssigneeIDs != nil {
		var as []GLUser
		for _, id := range *in.AssigneeIDs {
			u, ok := g.userByID(id)
			if !ok {
				writeJSON(c.w, http.StatusUnprocessableEntity, map[string]any{"message": map[string][]string{"assignees": {"are invalid"}}})
				return
			}
			as = append(as, u)
		}
		if as == nil {
			as = []GLUser{}
		}
		c.it.Assignees, c.it.UpdatedAt = as, at
		g.resolveTodos(c.it, c.user.ID, at)
	}
	writeJSON(c.w, http.StatusOK, c.it)
}

func (g *GitLab) userByID(id int64) (GLUser, bool) {
	for _, u := range g.users {
		if u.ID == id {
			return u, true
		}
	}
	return GLUser{}, false
}

func (g *GitLab) listNotes(c *glCall) {
	out := slices.Clone(c.ps.notes[c.it.ID])
	if out == nil {
		out = []GLNote{}
	}
	if c.r.URL.Query().Get("sort") != "asc" {
		slices.Reverse(out)
	}
	writeJSON(c.w, http.StatusOK, glPage(c, out))
}

func (g *GitLab) createNote(c *glCall) {
	var in struct {
		Body     *string `json:"body"`
		Internal bool    `json:"internal"`
	}
	if !c.writable() || !c.decode(&in) {
		return
	}
	if in.Body == nil || strings.TrimSpace(*in.Body) == "" {
		writeJSON(c.w, http.StatusBadRequest, map[string]any{"message": map[string][]string{"note": {"can't be blank"}}})
		return
	}
	// Quick actions run first, as GitLab does; a body of nothing but commands creates no note (202).
	at := g.now()
	cmds, rest := GitLabQuickActions(*in.Body)
	if len(cmds) > 0 {
		changes, summary := g.runCommands(c.it, cmds, c.user, at)
		if len(changes) > 0 {
			g.resolveTodos(c.it, c.user.ID, at)
		}
		if rest == "" {
			writeJSON(c.w, http.StatusAccepted, map[string]any{"commands_changes": changes, "summary": summary})
			return
		}
	} else {
		rest = *in.Body
	}
	n := g.addNote(c.ps, c.it, rest, c.user, in.Internal, false, at)
	writeJSON(c.w, http.StatusCreated, n)
}

func (g *GitLab) award(c *glCall) {
	var in struct {
		Name string `json:"name"`
	}
	if !c.writable() || !c.decode(&in) {
		return
	}
	if in.Name == "" {
		writeJSON(c.w, http.StatusBadRequest, map[string]string{"error": "name is missing"})
		return
	}
	for _, a := range c.ps.awards[c.it.ID] {
		if a.Name == in.Name && a.User.ID == c.user.ID {
			writeJSON(c.w, http.StatusBadRequest, map[string]any{"message": map[string][]string{"name": {"has already been taken"}}})
			return
		}
	}
	typ := "Issue"
	if c.it.Kind == "merge_request" {
		typ = "MergeRequest"
	}
	a := GLAward{ID: g.id(), Name: in.Name, User: c.user, CreatedAt: g.now(), AwardableID: c.it.ID, AwardableType: typ}
	c.ps.awards[c.it.ID] = append(c.ps.awards[c.it.ID], a)
	g.resolveTodos(c.it, c.user.ID, a.CreatedAt)
	writeJSON(c.w, http.StatusCreated, a)
}

// listEvents serves note events (target_type=note, action=commented), newest first unless sort=asc. Other filters
// answer an empty list: the fake records only note events. after and before have day precision, as GitLab's.
func (g *GitLab) listEvents(c *glCall) {
	q := c.r.URL.Query()
	out := []GLEvent{}
	if tt := q.Get("target_type"); (tt == "" || tt == "note") && (q.Get("action") == "" || q.Get("action") == "commented") {
		var after string
		if v := q.Get("after"); v != "" {
			d, err := time.Parse("2006-01-02", v)
			if err != nil {
				writeJSON(c.w, http.StatusBadRequest, map[string]string{"error": "after is invalid"})
				return
			}
			after = d.AddDate(0, 0, 1).Format("2006-01-02")
		}
		for _, e := range c.ps.events {
			if after == "" || e.CreatedAt >= after {
				out = append(out, e)
			}
		}
	}
	if q.Get("sort") != "asc" {
		slices.Reverse(out)
	}
	writeJSON(c.w, http.StatusOK, glPage(c, out))
}

// listMembers answers GET /projects/{project}/members/all: the project's members as developers (30), only the
// user_ids[] asked for when any are.
func (g *GitLab) listMembers(c *glCall) {
	want := c.r.URL.Query()["user_ids[]"]
	out := []map[string]any{}
	for _, name := range c.ps.members {
		u, ok := g.users[name]
		if !ok || len(want) > 0 && !slices.Contains(want, strconv.FormatInt(u.ID, 10)) {
			continue
		}
		out = append(out, map[string]any{"id": u.ID, "username": u.Username, "name": u.Name, "state": u.State, "access_level": 30})
	}
	writeJSON(c.w, http.StatusOK, out)
}

// getMilestone answers GET /projects/{project}/milestones/{milestone}: a milestone of the widgets project by its
// global id.
func (g *GitLab) getMilestone(c *glCall) {
	id, _ := strconv.ParseInt(c.r.PathValue("milestone"), 10, 64)
	m, ok := GitLabMilestones[id]
	if !ok || c.ps.project.ID != GitLabProject {
		glError(c.w, http.StatusNotFound, "404 Milestone Not Found")
		return
	}
	writeJSON(c.w, http.StatusOK, map[string]any{"id": m.ID, "iid": m.IID, "project_id": GitLabProject, "title": m.Title,
		"state": "active", "due_date": nil})
}
