package fakes

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// GitHub fakes the GitHub REST API subset the v1 connector uses: /user, /user/repos, repos, issues, issue comments,
// pulls, reviews, labels, assignees, reactions and notifications. State starts from the fixtures in
// fixtures.go (and loadGitHubActivityFixtures) and is mutable per Env.
//
// For watches the issue list takes since, sort and direction, the issue, pull request and notification lists
// answer with an ETag and honour If-None-Match with 304, the notification list also with Last-Modified,
// If-Modified-Since and X-Poll-Interval, and the change script's changes (Script.Apply) show in the API: see
// GitHub.apply for how a Change maps onto issues, pull requests, comments and notifications.
//
// The fakes' test manifest (manifests/github.json) keeps the smaller shape the broker and gateway tests are written
// against, with one addition (github.issue.assignee.remove, a delete_body route for the broker's body check). Its
// OAuth scopes still list read:org, which the real manifest dropped: the broker's OAuth test asserts the authorize
// URL's scope ("read:org repo", broker/internal/outbound/oauth_test.go), and the fake OAuth client and test token
// (oauth.go, tokens.go) grant it too, so dropping it is a change to those shared tests, not to this fake. The
// connector itself needs only repo: its conformance goldens run with a repo-only token (the fake checks scopes).
type GitHub struct {
	tokens *Tokens
	oauth  *OAuthServer

	mu       sync.Mutex
	users    map[string]GHUser // login → user
	repos    map[string]*ghRepoState
	nextID   int64
	requests int
	// issuePage caps the pages of the lists SetIssuePage names; 0 is GitHub's 100.
	issuePage int
	// sinceExclusive (SetSinceExclusive, github_activity.go) leaves out of a list's since the items of that second.
	sinceExclusive bool
	// newestFirst (SetNewestFirst, github_activity.go) turns the order of a repository's items of one second around.
	newestFirst bool
	// permissionStatus fails the collaborator permission endpoint (FailGitHubPermission); permissionLookups counts
	// its requests (github_permissions.go).
	permissionStatus, permissionLookups int

	// threads are the notification threads per login, keyed by the subject's repository and number.
	threads    map[string]map[ghThreadKey]*GHThread
	nextThread int

	// Script is the change script in front of the API (Env sets it).
	Script *Script

	fileState ghFileState // github_files.go
}

// GHUser is a GitHub user as the API returns it.
type GHUser struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Name  string `json:"name,omitempty"`
	Type  string `json:"type"`
}

// GHRepo is a repository.
type GHRepo struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	FullName      string `json:"full_name"`
	Private       bool   `json:"private"`
	Owner         GHUser `json:"owner"`
	DefaultBranch string `json:"default_branch"`
	Description   string `json:"description,omitempty"`
}

// GHLabel is an issue label.
type GHLabel struct {
	Name string `json:"name"`
}

// GHIssue is an issue (or a pull request in the issues list, with PullRequest set).
type GHIssue struct {
	ID            int64      `json:"id"`
	RepositoryURL string     `json:"repository_url,omitempty"`
	Number        int        `json:"number"`
	Title         string     `json:"title"`
	Body          string     `json:"body"`
	State         string     `json:"state"`
	StateReason   *string    `json:"state_reason"`
	User          GHUser     `json:"user"`
	Labels        []GHLabel  `json:"labels"`
	Assignees     []GHUser   `json:"assignees"`
	Comments      int        `json:"comments"`
	PullRequest   *GHPullRef `json:"pull_request,omitempty"`
	HTMLURL       string     `json:"html_url"`
	CreatedAt     string     `json:"created_at"`
	UpdatedAt     string     `json:"updated_at"`
	ClosedAt      *string    `json:"closed_at"`
	// Sub-issues (github_subissues.go): the parent's REST URL and the count of sub-issues, as GitHub answers them on
	// an issue that has either; left out otherwise.
	ParentIssueURL   *string             `json:"parent_issue_url,omitempty"`
	SubIssuesSummary *GHSubIssuesSummary `json:"sub_issues_summary,omitempty"`
	// Milestone is the issue's milestone, null for none (github.issue.update sets it).
	Milestone *GHMilestone `json:"milestone"`
}

// GHMilestone is a repository's milestone.
type GHMilestone struct {
	Number int    `json:"number"`
	Title  string `json:"title"`
}

// GHPullRef marks an issue as a pull request.
type GHPullRef struct {
	URL string `json:"url"`
}

// GHComment is an issue comment.
type GHComment struct {
	ID        int64  `json:"id"`
	IssueURL  string `json:"issue_url,omitempty"`
	Body      string `json:"body"`
	User      GHUser `json:"user"`
	HTMLURL   string `json:"html_url"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// GHPull is a pull request.
type GHPull struct {
	ID        int64  `json:"id"`
	Number    int    `json:"number"`
	Title     string `json:"title"`
	Body      string `json:"body"`
	State     string `json:"state"`
	User      GHUser `json:"user"`
	Merged    bool   `json:"merged"`
	Mergeable bool   `json:"mergeable"`
	Head      GHRef  `json:"head"`
	Base      GHRef  `json:"base"`
	HTMLURL   string `json:"html_url"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at,omitempty"`
	ClosedAt  string `json:"closed_at,omitempty"`
	MergedAt  string `json:"merged_at,omitempty"`
	// RequestedReviewers are the people asked to review (the review-requested: search).
	RequestedReviewers []GHUser `json:"requested_reviewers,omitempty"`
	// AutoMerge is set when auto-merge is on; null otherwise, as GitHub answers.
	AutoMerge *GHAutoMerge `json:"auto_merge"`
}

// GHAutoMerge is a pull request's auto-merge request.
type GHAutoMerge struct {
	EnabledBy   GHUser `json:"enabled_by"`
	MergeMethod string `json:"merge_method"`
}

// GHRef is a branch reference.
type GHRef struct {
	Ref  string  `json:"ref"`
	SHA  string  `json:"sha"`
	Repo *GHRepo `json:"repo,omitempty"`
}

type ghRepoState struct {
	repo      GHRepo
	access    []string // logins with access
	issues    []*GHIssue
	comments  map[int][]GHComment
	pulls     map[int]*GHPull
	reviews   map[int][]GHReview
	reactions map[string][]GHReaction // "issue/<number>" or "comment/<id>"
	statuses  map[string][]GHStatus   // commit sha → statuses (github_search.go)
	checkRuns map[string][]GHCheckRun // commit sha → check runs (github_search.go)
	deleted   bool
	// subIssues are the sub-issues of an issue by its number, in priority order (github_subissues.go).
	subIssues map[int][]ghIssueKey
	// roles are users' repository roles by lower-case login (github_permissions.go).
	roles map[string]string
	// closes are the issues a pull request closes, by its number (github_links.go).
	closes map[int][]ghIssueKey
	// milestones are the repository's milestones by number (an issue update's milestone must name one).
	milestones map[int]GHMilestone
	// reviewComments are the comments on the code of its pull requests (github_activity.go).
	reviewComments []GHReviewComment
}

func newGitHub(t *Tokens) *GitHub {
	g := &GitHub{tokens: t, users: map[string]GHUser{}, repos: map[string]*ghRepoState{}, nextID: 9000000,
		threads: map[string]map[ghThreadKey]*GHThread{}}
	loadGitHubFixtures(g)
	loadGitHubActivityFixtures(g)
	loadGitHubGapFixtures(g)
	loadGitHubSubIssueFixtures(g)
	loadGitHubLinkFixtures(g)
	loadGitHubPermissionFixtures(g)
	loadGitHubReviewCommentFixtures(g)
	return g
}

// Issue returns a copy of an issue's current state, for assertions after a write.
func (g *GitHub) Issue(owner, repo string, number int) (GHIssue, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	rs := g.repos[owner+"/"+repo]
	if rs == nil {
		return GHIssue{}, false
	}
	for _, is := range rs.issues {
		if is.Number == number {
			return *is, true
		}
	}
	return GHIssue{}, false
}

// Comments returns the comments of an issue.
func (g *GitHub) Comments(owner, repo string, number int) []GHComment {
	g.mu.Lock()
	defer g.mu.Unlock()
	if rs := g.repos[owner+"/"+repo]; rs != nil {
		return slices.Clone(rs.comments[number])
	}
	return nil
}

// AddRepo adds an empty private repository <GitHubOrg>/<name> the test user (GitHubLogin) can use, as the
// scripted changes' target "<GitHubOrg>/<name>". Adding one that exists does nothing.
func (g *GitHub) AddRepo(name string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	full := GitHubOrg + "/" + name
	if g.repos[full] != nil {
		return
	}
	g.repos[full] = &ghRepoState{
		repo: GHRepo{ID: g.id(), Name: name, FullName: full, Private: true,
			Owner: GHUser{ID: 7700001, Login: GitHubOrg, Type: "Organization"}, DefaultBranch: "main"},
		access: []string{GitHubLogin}, comments: map[int][]GHComment{}, pulls: map[int]*GHPull{},
	}
}

// AddUser adds a person who may write to owner/repo, for a sign-in as one of many accounts (login_hint). Adding one that
// exists gives them the repository.
func (g *GitHub) AddUser(login, owner, repo string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	rs := g.repos[owner+"/"+repo]
	if rs == nil {
		return
	}
	if _, ok := g.users[login]; !ok {
		g.users[login] = GHUser{ID: g.id(), Login: login, Type: "User"}
	}
	if !slices.Contains(rs.access, login) {
		rs.access = append(rs.access, login)
	}
}

// SetIssuePage caps the pages of the issue list, a repository's comments and a pull request's reviews at n items whatever
// per_page asks (0: GitHub's 100), so a backlog takes many pages: a test's poll storm then spends many requests on few
// issues (and few events).
func (g *GitHub) SetIssuePage(n int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.issuePage = n
}

// RepoDeleted reports whether DELETE /repos/{owner}/{repo} was executed.
func (g *GitHub) RepoDeleted(owner, repo string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	rs := g.repos[owner+"/"+repo]
	return rs != nil && rs.deleted
}

func (g *GitHub) handler() http.Handler {
	if g.Script != nil {
		g.Script.Apply = g.apply
	}
	mux := http.NewServeMux()
	mux.HandleFunc("DELETE /applications/{client}/token", g.revokeToken)
	mux.HandleFunc("GET /user", g.auth(g.getUser))
	mux.HandleFunc("GET /user/repos", g.auth(g.listRepos))
	mux.HandleFunc("GET /repos/{owner}/{repo}", g.auth(g.repo(g.getRepo)))
	mux.HandleFunc("DELETE /repos/{owner}/{repo}", g.auth(g.repo(g.deleteRepo)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/collaborators/{username}/permission", g.auth(g.repo(g.collaboratorPermission)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/milestones/{number}", g.auth(g.repo(g.getMilestone)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/issues", g.auth(g.repo(g.listIssues)))
	mux.HandleFunc("POST /repos/{owner}/{repo}/issues", g.auth(g.repo(g.createIssue)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/issues/{number}", g.auth(g.repo(g.getIssue)))
	mux.HandleFunc("PATCH /repos/{owner}/{repo}/issues/{number}", g.auth(g.repo(g.updateIssue)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/issues/{number}/sub_issues", g.auth(g.repo(g.listSubIssues)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/issues/{number}/parent", g.auth(g.repo(g.getParentIssue)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/issues/comments", g.auth(g.repo(g.listRepoComments)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/pulls/comments", g.auth(g.repo(g.listRepoReviewComments)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/issues/{number}/comments", g.auth(g.repo(g.listComments)))
	mux.HandleFunc("POST /repos/{owner}/{repo}/issues/{number}/comments", g.auth(g.repo(g.createComment)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/pulls", g.auth(g.repo(g.listPulls)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/pulls/{number}", g.auth(g.repo(g.getPull)))
	mux.HandleFunc("PUT /repos/{owner}/{repo}/pulls/{number}/merge", g.auth(g.repo(g.mergePull)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/pulls/{number}/reviews", g.auth(g.repo(g.listReviews)))
	mux.HandleFunc("POST /repos/{owner}/{repo}/issues/{number}/labels", g.auth(g.repo(g.addLabels)))
	mux.HandleFunc("DELETE /repos/{owner}/{repo}/issues/{number}/labels/{label}", g.auth(g.repo(g.removeLabel)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/assignees/{login}", g.auth(g.repo(g.assignable)))
	mux.HandleFunc("POST /repos/{owner}/{repo}/issues/{number}/assignees", g.auth(g.repo(g.assignees(true))))
	mux.HandleFunc("DELETE /repos/{owner}/{repo}/issues/{number}/assignees", g.auth(g.repo(g.assignees(false))))
	mux.HandleFunc("POST /repos/{owner}/{repo}/issues/{number}/reactions", g.auth(g.repo(g.react(false))))
	mux.HandleFunc("POST /repos/{owner}/{repo}/issues/comments/{number}/reactions", g.auth(g.repo(g.react(true))))
	mux.HandleFunc("GET /notifications", g.auth(g.listNotifications))
	mux.HandleFunc("GET /search/issues", g.auth(g.searchIssues))
	mux.HandleFunc("GET /repos/{owner}/{repo}/commits/{ref}/status", g.auth(g.repo(g.combinedStatus)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/commits/{ref}/check-runs", g.auth(g.repo(g.checkRunList)))
	mux.HandleFunc("POST /repos/{owner}/{repo}/pulls/{number}/reviews", g.auth(g.repo(g.createReview)))
	g.fileRoutes(mux)                                  // github_files.go
	mux.HandleFunc("POST /graphql", g.auth(g.graphql)) // raw GraphQL requests
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { ghError(w, http.StatusNotFound, "Not Found") })
	return g.Script.Handler(mux)
}

// scriptAuth accepts a request for the change script with any GitHub token the fake issued.
func (g *GitHub) scriptAuth(r *http.Request) bool {
	_, ok := g.tokens.Lookup(ServiceGitHub, bearer(r, "Bearer", "token"))
	return ok
}

type ghCall struct {
	w     http.ResponseWriter
	r     *http.Request
	grant Grant
	user  GHUser
	repo  *ghRepoState
}

func ghError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"message": msg, "documentation_url": "https://docs.github.com/rest"})
}

func (g *GitHub) auth(next func(*ghCall)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		grant, ok := g.tokens.Lookup(ServiceGitHub, bearer(r, "Bearer", "token"))
		if !ok {
			ghError(w, http.StatusUnauthorized, "Bad credentials")
			return
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		g.requests++
		w.Header().Set("X-OAuth-Scopes", strings.Join(grant.Scopes, ", "))
		w.Header().Set("X-GitHub-Request-Id", fmt.Sprintf("FAKE:%08X", g.requests))
		w.Header().Set("X-RateLimit-Limit", "5000")
		w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(5000-g.requests))
		next(&ghCall{w: w, r: r, grant: grant, user: g.users[grant.Account]})
	}
}

func (g *GitHub) repo(next func(*ghCall)) func(*ghCall) {
	return func(c *ghCall) {
		rs := g.repos[c.r.PathValue("owner")+"/"+c.r.PathValue("repo")]
		if rs == nil || rs.deleted || !slices.Contains(rs.access, c.user.Login) {
			ghError(c.w, http.StatusNotFound, "Not Found")
			return
		}
		c.repo = rs
		next(c)
	}
}

func (g *GitHub) id() int64 { g.nextID++; return g.nextID }

func (c *ghCall) needScope(scope string) bool {
	if !slices.Contains(c.grant.Scopes, scope) {
		ghError(c.w, http.StatusForbidden, "Resource not accessible by integration")
		return false
	}
	return true
}

func (g *GitHub) getUser(c *ghCall) { writeJSON(c.w, http.StatusOK, c.user) }

func (g *GitHub) listRepos(c *ghCall) {
	out := []GHRepo{}
	for _, k := range sortedKeys(g.repos) {
		if rs := g.repos[k]; !rs.deleted && slices.Contains(rs.access, c.user.Login) {
			out = append(out, rs.repo)
		}
	}
	writeJSON(c.w, http.StatusOK, out)
}

// getRepo answers the repository with the caller's permissions, as GitHub does for an authenticated request: from
// the caller's role (github_permissions.go); a caller without one may pull a public repository and nothing else.
func (g *GitHub) getRepo(c *ghCall) {
	role := c.repo.roles[strings.ToLower(c.user.Login)]
	perms := map[string]bool{"admin": role == "admin", "maintain": role == "admin" || role == "maintain",
		"push": pushRole(role), "triage": pushRole(role) || role == "triage",
		"pull": role != "" || !c.repo.repo.Private}
	b, _ := json.Marshal(c.repo.repo)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	out["permissions"] = perms
	writeJSON(c.w, http.StatusOK, out)
}

// pushRole reports whether a repository role may push.
func pushRole(role string) bool { return role == "admin" || role == "maintain" || role == "write" }

// GHMilestoneAnswer is a milestone as GET .../milestones/{number} answers it.
type GHMilestoneAnswer struct {
	Number int     `json:"number"`
	Title  string  `json:"title"`
	State  string  `json:"state"`
	DueOn  *string `json:"due_on"`
}

func (g *GitHub) getMilestone(c *ghCall) {
	n, _ := strconv.Atoi(c.r.PathValue("number"))
	m, ok := c.repo.milestones[n]
	if !ok {
		ghError(c.w, http.StatusNotFound, "Not Found")
		return
	}
	writeJSON(c.w, http.StatusOK, GHMilestoneAnswer{Number: m.Number, Title: m.Title, State: "open"})
}

func (g *GitHub) deleteRepo(c *ghCall) {
	if !slices.Contains(c.grant.Scopes, "delete_repo") {
		ghError(c.w, http.StatusForbidden, "Must have admin rights to Repository.")
		return
	}
	c.repo.deleted = true
	c.w.WriteHeader(http.StatusNoContent)
}

// page applies GitHub's per_page/page pagination and sets the Link header.
func page[T any](c *ghCall, items []T) []T { return pageUpTo(c, items, 100) }

// pageUpTo is page with at most limit items a page, whatever per_page asks (GitHub caps per_page at 100).
func pageUpTo[T any](c *ghCall, items []T, limit int) []T {
	per, _ := strconv.Atoi(c.r.URL.Query().Get("per_page"))
	if per <= 0 {
		per = 30
	}
	per = min(per, limit)
	p, _ := strconv.Atoi(c.r.URL.Query().Get("page"))
	p = max(p, 1)
	start := min((p-1)*per, len(items))
	end := min(start+per, len(items))
	if end < len(items) {
		q := c.r.URL.Query()
		q.Set("page", strconv.Itoa(p+1))
		q.Set("per_page", strconv.Itoa(per))
		c.w.Header().Set("Link", fmt.Sprintf(`<https://%s%s?%s>; rel="next"`, HostGitHubAPI, c.r.URL.Path, q.Encode()))
	}
	return items[start:end]
}

// listIssues lists issues and pull requests: state (open by default), since (updated at or after, RFC 3339), and
// sort (created or updated) with direction (desc by default). Without sort the fixture order stays (the connector's
// goldens rely on it). The answer carries an ETag and honours If-None-Match.
func (g *GitHub) listIssues(c *ghCall) {
	q := c.r.URL.Query()
	state := q.Get("state")
	if state == "" {
		state = "open"
	}
	since, ok := ghSince(c)
	if !ok {
		return
	}
	out := []GHIssue{}
	for _, is := range c.repo.issues {
		if (state == "all" || is.State == state) && g.changedSince(is.UpdatedAt, since) {
			out = append(out, *is)
		}
	}
	if g.newestFirst {
		slices.Reverse(out)
	}
	if !ghSort(c, out, func(is GHIssue) string { return is.CreatedAt }, func(is GHIssue) string { return is.UpdatedAt }) {
		return
	}
	ghList(c, pageUpTo(c, out, cmp.Or(g.issuePage, 100)))
}

// ghTime parses a fixture or change time; the zero time when it doesn't parse.
func ghTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

// ghSort sorts by the sort parameter (created, updated) and direction (asc, desc; desc by default), stably; no sort
// parameter keeps the order. An unknown value answers 422 and returns false.
func ghSort[T any](c *ghCall, items []T, created, updated func(T) string) bool {
	q := c.r.URL.Query()
	var key func(T) string
	switch q.Get("sort") {
	case "":
		return true
	case "created":
		key = created
	case "updated":
		key = updated
	default:
		ghError(c.w, http.StatusUnprocessableEntity, "Validation Failed")
		return false
	}
	desc := true
	switch q.Get("direction") {
	case "", "desc":
	case "asc":
		desc = false
	default:
		ghError(c.w, http.StatusUnprocessableEntity, "Validation Failed")
		return false
	}
	slices.SortStableFunc(items, func(a, b T) int {
		if desc {
			return ghTime(key(b)).Compare(ghTime(key(a)))
		}
		return ghTime(key(a)).Compare(ghTime(key(b)))
	})
	return true
}

// ghList answers a list with an ETag over its body; a matching If-None-Match gets 304 without a body.
func ghList(c *ghCall, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		ghError(c.w, http.StatusInternalServerError, "Server Error")
		return
	}
	sum := sha256.Sum256(b)
	etag := `W/"` + hex.EncodeToString(sum[:16]) + `"`
	c.w.Header().Set("ETag", etag)
	if c.r.Header.Get("If-None-Match") == etag {
		c.w.WriteHeader(http.StatusNotModified)
		return
	}
	c.w.Header().Set("Content-Type", "application/json; charset=utf-8")
	c.w.WriteHeader(http.StatusOK)
	_, _ = c.w.Write(append(b, '\n'))
}

// now is the time the fake stamps on changes: the change script's clock, or the fixture time without a script.
func (g *GitHub) now() string {
	if g.Script == nil {
		return fixtureTime
	}
	return g.Script.Clock().Now().UTC().Format(time.RFC3339)
}

func (g *GitHub) findIssue(c *ghCall) *GHIssue {
	n, err := strconv.Atoi(c.r.PathValue("number"))
	if err == nil {
		for _, is := range c.repo.issues {
			if is.Number == n {
				return is
			}
		}
	}
	ghError(c.w, http.StatusNotFound, "Not Found")
	return nil
}

func (g *GitHub) getIssue(c *ghCall) {
	if is := g.findIssue(c); is != nil {
		writeJSON(c.w, http.StatusOK, is)
	}
}

type ghIssueInput struct {
	Title       *string         `json:"title"`
	Body        *string         `json:"body"`
	State       *string         `json:"state"`
	StateReason *string         `json:"state_reason"`
	Labels      []string        `json:"labels"`
	Assignees   []string        `json:"assignees"`
	Milestone   json.RawMessage `json:"milestone"`
	// bodyNull is set by updateIssue for "body": null, which GitHub takes as clearing the text.
	bodyNull bool
}

func (c *ghCall) decode(v any) bool {
	dec := json.NewDecoder(c.r.Body)
	if err := dec.Decode(v); err != nil {
		ghError(c.w, http.StatusBadRequest, "Problems parsing JSON")
		return false
	}
	return true
}

func (g *GitHub) createIssue(c *ghCall) {
	var in ghIssueInput
	if !c.needScope("repo") || !c.decode(&in) {
		return
	}
	if in.Title == nil || *in.Title == "" {
		writeJSON(c.w, http.StatusUnprocessableEntity, map[string]any{"message": "Validation Failed", "errors": []map[string]string{{"resource": "Issue", "field": "title", "code": "missing_field"}}})
		return
	}
	num := len(c.repo.issues) + 1
	for _, is := range c.repo.issues {
		num = max(num, is.Number+1)
	}
	now := g.now()
	is := &GHIssue{ID: g.id(), Number: num, Title: *in.Title, State: "open", User: c.user, Labels: []GHLabel{},
		Assignees: []GHUser{}, RepositoryURL: c.repo.apiURL(), HTMLURL: fmt.Sprintf("https://github.com/%s/issues/%d", c.repo.repo.FullName, num),
		CreatedAt: now, UpdatedAt: now}
	if in.Body != nil {
		is.Body = *in.Body
	}
	for _, l := range in.Labels {
		is.Labels = append(is.Labels, GHLabel{Name: l})
	}
	c.repo.issues = append(c.repo.issues, is)
	c.w.Header().Set("Location", fmt.Sprintf("https://%s/repos/%s/issues/%d", HostGitHubAPI, c.repo.repo.FullName, num))
	writeJSON(c.w, http.StatusCreated, is)
}

func (g *GitHub) updateIssue(c *ghCall) {
	var raw map[string]json.RawMessage
	if !c.needScope("repo") || !c.decode(&raw) {
		return
	}
	b, _ := json.Marshal(raw)
	var in ghIssueInput
	if err := json.Unmarshal(b, &in); err != nil {
		ghError(c.w, http.StatusUnprocessableEntity, "Validation Failed")
		return
	}
	in.bodyNull = string(raw["body"]) == "null"
	is := g.findIssue(c)
	if is == nil {
		return
	}
	if !pushRole(c.repo.roles[strings.ToLower(c.user.Login)]) {
		// GitHub drops the milestone, labels and assignees silently for a caller without push access.
		in.Milestone, in.Labels, in.Assignees = nil, nil, nil
	}
	for _, login := range in.Assignees {
		// GitHub refuses a login that names no user (one it can't assign is left out without an error).
		if _, ok := g.users[strings.ToLower(login)]; !ok {
			ghError(c.w, http.StatusUnprocessableEntity, "Validation Failed")
			return
		}
	}
	if in.Milestone != nil {
		if string(in.Milestone) == "null" {
			is.Milestone = nil
		} else {
			var n int
			_ = json.Unmarshal(in.Milestone, &n)
			m, ok := c.repo.milestones[n]
			if !ok {
				ghError(c.w, http.StatusUnprocessableEntity, "Validation Failed")
				return
			}
			is.Milestone = &m
		}
	}
	if in.Title != nil {
		is.Title = *in.Title
	}
	if in.Body != nil {
		is.Body = *in.Body
	} else if in.bodyNull {
		is.Body = ""
	}
	if in.State != nil {
		if *in.State != "open" && *in.State != "closed" {
			ghError(c.w, http.StatusUnprocessableEntity, "Validation Failed")
			return
		}
		if p := c.repo.pulls[is.Number]; p != nil && p.Merged && *in.State == "open" {
			ghError(c.w, http.StatusUnprocessableEntity, "Validation Failed")
			return
		}
		g.setState(c.repo, is, *in.State, in.StateReason, g.now())
	}
	if in.Labels != nil {
		is.Labels = []GHLabel{}
		for _, l := range in.Labels {
			is.Labels = append(is.Labels, GHLabel{Name: l})
		}
	}
	if in.Assignees != nil {
		is.Assignees = []GHUser{}
		for _, login := range in.Assignees {
			if u, ok := g.users[strings.ToLower(login)]; ok && slices.Contains(c.repo.access, u.Login) {
				is.Assignees = append(is.Assignees, u)
			}
		}
	}
	c.repo.touch(is, g.now())
	writeJSON(c.w, http.StatusOK, is)
}

func (g *GitHub) listComments(c *ghCall) {
	is := g.findIssue(c)
	if is == nil {
		return
	}
	out := append([]GHComment{}, c.repo.comments[is.Number]...)
	writeJSON(c.w, http.StatusOK, page(c, out))
}

func (g *GitHub) createComment(c *ghCall) {
	var in struct {
		Body *string `json:"body"`
	}
	if !c.needScope("repo") || !c.decode(&in) {
		return
	}
	is := g.findIssue(c)
	if is == nil {
		return
	}
	if in.Body == nil || *in.Body == "" {
		ghError(c.w, http.StatusUnprocessableEntity, "Validation Failed")
		return
	}
	cm := g.comment(c.repo, is, c.user, *in.Body, g.now())
	writeJSON(c.w, http.StatusCreated, cm)
}

func (g *GitHub) listPulls(c *ghCall) {
	state := c.r.URL.Query().Get("state")
	if state == "" {
		state = "open"
	}
	out := []GHPull{}
	for _, n := range sortedKeys(c.repo.pulls) {
		if p := c.repo.pulls[n]; state == "all" || p.State == state {
			out = append(out, *p)
		}
	}
	if !ghSort(c, out, func(p GHPull) string { return p.CreatedAt }, func(p GHPull) string { return p.UpdatedAt }) {
		return
	}
	ghList(c, page(c, out))
}

func (g *GitHub) findPull(c *ghCall) *GHPull {
	n, _ := strconv.Atoi(c.r.PathValue("number"))
	if p := c.repo.pulls[n]; p != nil {
		return p
	}
	ghError(c.w, http.StatusNotFound, "Not Found")
	return nil
}

func (g *GitHub) getPull(c *ghCall) {
	if p := g.findPull(c); p != nil {
		writeJSON(c.w, http.StatusOK, p)
	}
}

func (g *GitHub) mergePull(c *ghCall) {
	if !c.needScope("repo") {
		return
	}
	p := g.findPull(c)
	if p == nil {
		return
	}
	if p.Merged || p.State != "open" {
		ghError(c.w, http.StatusMethodNotAllowed, "Pull Request is not mergeable")
		return
	}
	now := g.now()
	p.Merged, p.MergedAt = true, now
	for _, is := range c.repo.issues {
		if is.Number == p.Number {
			g.setState(c.repo, is, "closed", nil, now)
			is.UpdatedAt = now
		}
	}
	writeJSON(c.w, http.StatusOK, map[string]any{"sha": "f00dfeedf00dfeedf00dfeedf00dfeedf00dfeed", "merged": true, "message": "Pull Request successfully merged"})
}

// --- reviews, labels, assignees, reactions, notifications, the change script ---

// GHReview is a pull request review.
type GHReview struct {
	ID          int64  `json:"id"`
	User        GHUser `json:"user"`
	State       string `json:"state"`
	Body        string `json:"body"`
	CommitID    string `json:"commit_id"`
	HTMLURL     string `json:"html_url"`
	SubmittedAt string `json:"submitted_at"`
}

// GHReaction is a reaction on an issue or a comment.
type GHReaction struct {
	ID        int64  `json:"id"`
	User      GHUser `json:"user"`
	Content   string `json:"content"`
	CreatedAt string `json:"created_at"`
}

// GHThread is a notification thread.
type GHThread struct {
	ID         string          `json:"id"`
	Unread     bool            `json:"unread"`
	Reason     string          `json:"reason"`
	UpdatedAt  string          `json:"updated_at"`
	LastReadAt *string         `json:"last_read_at"`
	Subject    GHThreadSubject `json:"subject"`
	Repository GHRepo          `json:"repository"`
}

// GHThreadSubject is what a thread is about.
type GHThreadSubject struct {
	Title string `json:"title"`
	URL   string `json:"url"`
	Type  string `json:"type"` // Issue, PullRequest
}

type ghThreadKey struct {
	repo   string
	number int
}

// GitHubPollInterval is the X-Poll-Interval the notification list asks for, in seconds.
const GitHubPollInterval = 60

// Notifications returns a login's notification threads, most recently updated first.
func (g *GitHub) Notifications(login string) []GHThread {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.threadList(login)
}

func (g *GitHub) threadList(login string) []GHThread {
	out := []GHThread{}
	for _, t := range g.threads[login] {
		out = append(out, *t)
	}
	slices.SortStableFunc(out, func(a, b GHThread) int {
		if c := ghTime(b.UpdatedAt).Compare(ghTime(a.UpdatedAt)); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

func (rs *ghRepoState) apiURL() string {
	return fmt.Sprintf("https://%s/repos/%s", HostGitHubAPI, rs.repo.FullName)
}

// setState opens or closes an issue (and the pull request of the same number), as GitHub records it.
func (g *GitHub) setState(rs *ghRepoState, is *GHIssue, state string, reason *string, now string) {
	if is.State == state {
		return
	}
	is.State = state
	p := rs.pulls[is.Number]
	if state == "closed" {
		r := "completed"
		if reason != nil && *reason != "" && p == nil {
			r = *reason
		}
		if p != nil {
			is.StateReason = nil
		} else {
			is.StateReason = &r
		}
		is.ClosedAt = &now
	} else {
		r := "reopened"
		is.StateReason, is.ClosedAt = &r, nil
		if p != nil {
			is.StateReason = nil
		}
	}
	if p != nil {
		p.State, p.UpdatedAt = state, now
		p.ClosedAt = ""
		if state == "closed" {
			p.ClosedAt = now
		}
	}
}

// touch moves an issue's (and its pull request's) updated_at.
func (rs *ghRepoState) touch(is *GHIssue, now string) {
	is.UpdatedAt = now
	if p := rs.pulls[is.Number]; p != nil {
		p.UpdatedAt = now
	}
}

// comment adds a comment, moves the issue's updated_at and notifies the other people with access.
func (g *GitHub) comment(rs *ghRepoState, is *GHIssue, by GHUser, body, now string) GHComment {
	cm := GHComment{ID: g.id(), Body: body, User: by, CreatedAt: now, UpdatedAt: now,
		IssueURL: fmt.Sprintf("%s/issues/%d", rs.apiURL(), is.Number)}
	cm.HTMLURL = fmt.Sprintf("https://github.com/%s/issues/%d#issuecomment-%d", rs.repo.FullName, is.Number, cm.ID)
	rs.comments[is.Number] = append(rs.comments[is.Number], cm)
	is.Comments++
	rs.touch(is, now)
	g.notify(rs, is, by.Login, body, "", now)
	return cm
}

// notify updates the notification thread of an issue for everyone with access but the actor: a mention of the
// login in text makes the reason "mention", a review request for it "review_requested"; otherwise a new thread is
// "subscribed" and an existing one keeps its reason.
func (g *GitHub) notify(rs *ghRepoState, is *GHIssue, actor, text, reviewRequested, now string) {
	key := ghThreadKey{repo: rs.repo.FullName, number: is.Number}
	for _, login := range rs.access {
		if login == actor {
			continue
		}
		if g.threads[login] == nil {
			g.threads[login] = map[ghThreadKey]*GHThread{}
		}
		t := g.threads[login][key]
		if t == nil {
			g.nextThread++
			subj := GHThreadSubject{Title: is.Title, Type: "Issue", URL: fmt.Sprintf("%s/issues/%d", rs.apiURL(), is.Number)}
			if is.PullRequest != nil {
				subj.Type, subj.URL = "PullRequest", fmt.Sprintf("%s/pulls/%d", rs.apiURL(), is.Number)
			}
			t = &GHThread{ID: strconv.Itoa(1000 + g.nextThread), Reason: "subscribed", Subject: subj, Repository: rs.repo}
			g.threads[login][key] = t
		}
		switch {
		case reviewRequested == login:
			t.Reason = "review_requested"
		case strings.Contains(text, "@"+login):
			t.Reason = "mention"
		}
		t.Subject.Title, t.Unread, t.UpdatedAt = is.Title, true, now
	}
}

func (g *GitHub) listReviews(c *ghCall) {
	if p := g.findPull(c); p != nil {
		ghList(c, pageUpTo(c, append([]GHReview{}, c.repo.reviews[p.Number]...), cmp.Or(g.issuePage, 100)))
	}
}

func (g *GitHub) addLabels(c *ghCall) {
	var in struct {
		Labels []string `json:"labels"`
	}
	if !c.needScope("repo") || !c.decode(&in) {
		return
	}
	is := g.findIssue(c)
	if is == nil {
		return
	}
	if len(in.Labels) == 0 {
		ghError(c.w, http.StatusUnprocessableEntity, "Validation Failed")
		return
	}
	for _, l := range in.Labels {
		if !slices.ContainsFunc(is.Labels, func(x GHLabel) bool { return strings.EqualFold(x.Name, l) }) {
			is.Labels = append(is.Labels, GHLabel{Name: l})
		}
	}
	c.repo.touch(is, g.now())
	writeJSON(c.w, http.StatusOK, is.Labels)
}

func (g *GitHub) removeLabel(c *ghCall) {
	if !c.needScope("repo") {
		return
	}
	is := g.findIssue(c)
	if is == nil {
		return
	}
	name := c.r.PathValue("label")
	i := slices.IndexFunc(is.Labels, func(x GHLabel) bool { return strings.EqualFold(x.Name, name) })
	if i < 0 {
		ghError(c.w, http.StatusNotFound, "Label does not exist")
		return
	}
	is.Labels = slices.Delete(is.Labels, i, i+1)
	c.repo.touch(is, g.now())
	writeJSON(c.w, http.StatusOK, is.Labels)
}

// assignable answers 204 for a login that can be assigned in the repository (a user with access to it), 404 for
// any other.
func (g *GitHub) assignable(c *ghCall) {
	u, ok := g.users[strings.ToLower(c.r.PathValue("login"))]
	if !ok || !slices.Contains(c.repo.access, u.Login) {
		ghError(c.w, http.StatusNotFound, "Not Found")
		return
	}
	c.w.WriteHeader(http.StatusNoContent)
}

// assignees adds or removes assignees; logins without access to the repository are ignored, as GitHub does.
func (g *GitHub) assignees(add bool) func(*ghCall) {
	return func(c *ghCall) {
		var in struct {
			Assignees []string `json:"assignees"`
		}
		if !c.needScope("repo") || !c.decode(&in) {
			return
		}
		is := g.findIssue(c)
		if is == nil {
			return
		}
		for _, login := range in.Assignees {
			has := slices.ContainsFunc(is.Assignees, func(u GHUser) bool { return strings.EqualFold(u.Login, login) })
			u, known := g.users[strings.ToLower(login)]
			switch {
			case add && !has && known && slices.Contains(c.repo.access, u.Login):
				is.Assignees = append(is.Assignees, u)
			case !add && has:
				is.Assignees = slices.DeleteFunc(is.Assignees, func(u GHUser) bool { return strings.EqualFold(u.Login, login) })
			}
		}
		if is.Assignees == nil {
			is.Assignees = []GHUser{}
		}
		c.repo.touch(is, g.now())
		status := http.StatusOK
		if add {
			status = http.StatusCreated
		}
		writeJSON(c.w, status, is)
	}
}

var ghReactions = []string{"+1", "-1", "laugh", "confused", "heart", "hooray", "rocket", "eyes"}

// react adds a reaction to an issue (onComment false; {number} is the issue) or a comment ({number} is its id). An
// existing reaction of the same user and content answers 200 with it.
func (g *GitHub) react(onComment bool) func(*ghCall) {
	return func(c *ghCall) {
		var in struct {
			Content string `json:"content"`
		}
		if !c.needScope("repo") || !c.decode(&in) {
			return
		}
		var key string
		if onComment {
			id, _ := strconv.ParseInt(c.r.PathValue("number"), 10, 64)
			found := false
			for _, cms := range c.repo.comments {
				found = found || slices.ContainsFunc(cms, func(cm GHComment) bool { return cm.ID == id })
			}
			if !found {
				ghError(c.w, http.StatusNotFound, "Not Found")
				return
			}
			key = "comment/" + strconv.FormatInt(id, 10)
		} else {
			is := g.findIssue(c)
			if is == nil {
				return
			}
			key = "issue/" + strconv.Itoa(is.Number)
		}
		if !slices.Contains(ghReactions, in.Content) {
			ghError(c.w, http.StatusUnprocessableEntity, "Validation Failed")
			return
		}
		for _, r := range c.repo.reactions[key] {
			if r.User.Login == c.user.Login && r.Content == in.Content {
				writeJSON(c.w, http.StatusOK, r)
				return
			}
		}
		r := GHReaction{ID: g.id(), User: c.user, Content: in.Content, CreatedAt: g.now()}
		c.repo.reactions[key] = append(c.repo.reactions[key], r)
		writeJSON(c.w, http.StatusCreated, r)
	}
}

// Reactions returns the reactions on an issue ("issue/<number>") or a comment ("comment/<id>").
func (g *GitHub) Reactions(owner, repo, key string) []GHReaction {
	g.mu.Lock()
	defer g.mu.Unlock()
	if rs := g.repos[owner+"/"+repo]; rs != nil {
		return slices.Clone(rs.reactions[key])
	}
	return nil
}

// participating are the reasons GitHub counts as taking part in a thread.
var participating = []string{"mention", "team_mention", "review_requested", "author", "comment", "assign", "state_change"}

// listNotifications lists the caller's threads, most recently updated first: unread only unless all=true,
// participating=true keeps the participating reasons, since keeps threads updated at or after it. It needs the repo or
// notifications scope. Every answer carries X-Poll-Interval, an ETag and Last-Modified (the newest thread's time);
// If-None-Match or If-Modified-Since that still match answer 304.
func (g *GitHub) listNotifications(c *ghCall) {
	if !slices.Contains(c.grant.Scopes, "repo") && !slices.Contains(c.grant.Scopes, "notifications") {
		ghError(c.w, http.StatusForbidden, "Resource not accessible by personal access token")
		return
	}
	q := c.r.URL.Query()
	var since time.Time
	if s := q.Get("since"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			ghError(c.w, http.StatusUnprocessableEntity, "Validation Failed")
			return
		}
		since = t
	}
	out := []GHThread{}
	var newest time.Time
	for _, t := range g.threadList(c.user.Login) {
		if (!t.Unread && q.Get("all") != "true") || (q.Get("participating") == "true" && !slices.Contains(participating, t.Reason)) ||
			ghTime(t.UpdatedAt).Before(since) {
			continue
		}
		out = append(out, t)
		if u := ghTime(t.UpdatedAt); u.After(newest) {
			newest = u
		}
	}
	c.w.Header().Set("X-Poll-Interval", strconv.Itoa(GitHubPollInterval))
	if !newest.IsZero() {
		c.w.Header().Set("Last-Modified", newest.UTC().Format(http.TimeFormat))
		if ims, err := http.ParseTime(c.r.Header.Get("If-Modified-Since")); err == nil && !newest.After(ims) {
			c.w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	ghList(c, page(c, out))
}

// apply makes a scripted change visible in the API (Script.Apply). Target is a repository, "owner/name"; a change
// for an unknown repository is ignored. Times are the change's At.
//
//	ChangeCreate   a new issue, or with Data["pull"] = true a pull request (also listed as an issue); ID is the
//	               number (default: the next one); Data: title, body, author (a login; default the other test user)
//	ChangeUpdate   issue ID: Data title, body, state ("open", "closed"), merged (true merges a pull request),
//	               labels ([]any of names), review_requested (a login)
//	ChangeComment  a comment on issue ID: Data body, author
//	ChangeDelete   deletes issue ID (GitHub lets admins delete issues; the lists stop showing it)
//
// Every change but a delete notifies the people with access to the repository (GitHub.notify).
func (g *GitHub) apply(ch Change) {
	g.mu.Lock()
	defer g.mu.Unlock()
	rs := g.repos[ch.Target]
	if rs == nil || rs.deleted {
		return
	}
	now := ch.At.UTC().Format(time.RFC3339)
	str := func(k string) string { v, _ := ch.Data[k].(string); return v }
	author := g.users[GitHubOtherLogin]
	if a := str("author"); a != "" {
		u, ok := g.users[a]
		if !ok {
			u = GHUser{ID: g.id(), Login: a, Type: "User"}
			g.users[a] = u
		}
		author = u
	}
	num, _ := strconv.Atoi(ch.ID)
	var is *GHIssue
	for _, x := range rs.issues {
		if x.Number == num {
			is = x
		}
	}
	switch ch.Kind {
	case ChangeCreate:
		if is != nil {
			return
		}
		if num == 0 {
			num = 1
			for _, x := range rs.issues {
				num = max(num, x.Number+1)
			}
		}
		is = &GHIssue{ID: g.id(), RepositoryURL: rs.apiURL(), Number: num, Title: str("title"), Body: str("body"), State: "open",
			User: author, Labels: []GHLabel{}, Assignees: []GHUser{}, CreatedAt: now, UpdatedAt: now,
			HTMLURL: fmt.Sprintf("https://github.com/%s/issues/%d", rs.repo.FullName, num)}
		if pull, _ := ch.Data["pull"].(bool); pull {
			is.HTMLURL = fmt.Sprintf("https://github.com/%s/pull/%d", rs.repo.FullName, num)
			is.PullRequest = &GHPullRef{URL: fmt.Sprintf("%s/pulls/%d", rs.apiURL(), num)}
			rs.pulls[num] = &GHPull{ID: g.id(), Number: num, Title: is.Title, Body: is.Body, State: "open", User: author,
				Mergeable: true, Head: GHRef{Ref: "change-" + strconv.Itoa(num), SHA: strings.Repeat("3", 40), Repo: &rs.repo},
				Base: GHRef{Ref: rs.repo.DefaultBranch, SHA: strings.Repeat("2", 40), Repo: &rs.repo}, HTMLURL: is.HTMLURL, CreatedAt: now, UpdatedAt: now}
		}
		rs.issues = append(rs.issues, is)
		g.notify(rs, is, author.Login, is.Body, "", now)
	case ChangeUpdate:
		if is == nil {
			return
		}
		p := rs.pulls[is.Number]
		if t := str("title"); t != "" {
			is.Title = t
			if p != nil {
				p.Title = t
			}
		}
		if b, ok := ch.Data["body"].(string); ok {
			is.Body = b
			if p != nil {
				p.Body = b
			}
		}
		if ls, ok := ch.Data["labels"].([]any); ok {
			is.Labels = []GHLabel{}
			for _, l := range ls {
				if s, ok := l.(string); ok {
					is.Labels = append(is.Labels, GHLabel{Name: s})
				}
			}
		}
		if st := str("state"); st == "open" || st == "closed" {
			g.setState(rs, is, st, nil, now)
		}
		if m, _ := ch.Data["merged"].(bool); m && p != nil && !p.Merged {
			p.Merged, p.MergedAt = true, now
			g.setState(rs, is, "closed", nil, now)
		}
		rs.touch(is, now)
		if rr, ok := g.users[str("review_requested")]; ok && p != nil && !slices.ContainsFunc(p.RequestedReviewers, func(u GHUser) bool { return u.Login == rr.Login }) {
			p.RequestedReviewers = append(p.RequestedReviewers, rr)
		}
		g.notify(rs, is, author.Login, is.Body, str("review_requested"), now)
	case ChangeComment:
		if is != nil {
			g.comment(rs, is, author, str("body"), now)
		}
	case ChangeDelete:
		if is != nil {
			rs.issues = slices.DeleteFunc(rs.issues, func(x *GHIssue) bool { return x == is })
			delete(rs.pulls, is.Number)
		}
	}
}

// loadGitHubActivityFixtures completes the fixtures: repository URLs on issues and comments, updated times on
// pull requests, an approving review on the open pull request, and two notification threads for GitHubLogin (a
// mention on issue 1 and a review request on the pull request; the first read, the second unread).
func loadGitHubActivityFixtures(g *GitHub) {
	for _, rs := range g.repos {
		rs.reviews, rs.reactions = map[int][]GHReview{}, map[string][]GHReaction{}
		for _, is := range rs.issues {
			is.RepositoryURL = rs.apiURL()
			is.Assignees = []GHUser{}
			if is.State == "closed" {
				r, at := "completed", fixtureTime
				is.StateReason, is.ClosedAt = &r, &at
			}
		}
		for n, cms := range rs.comments {
			for i := range cms {
				cms[i].IssueURL, cms[i].UpdatedAt = fmt.Sprintf("%s/issues/%d", rs.apiURL(), n), cms[i].CreatedAt
			}
		}
		for _, p := range rs.pulls {
			p.UpdatedAt = fixtureTime
			p.Head.Repo, p.Base.Repo = &rs.repo, &rs.repo
		}
	}
	widgets := g.repos[GitHubOrg+"/"+GitHubRepo]
	widgets.reviews[GitHubPull] = []GHReview{{ID: 8830001, User: g.users[GitHubOtherLogin], State: "APPROVED", Body: "Looks good to me.",
		CommitID: widgets.pulls[GitHubPull].Head.SHA, SubmittedAt: fixtureTime,
		HTMLURL: fmt.Sprintf("https://github.com/%s/pull/%d#pullrequestreview-8830001", widgets.repo.FullName, GitHubPull)}}
	read := fixtureTime
	g.threads[GitHubLogin] = map[ghThreadKey]*GHThread{
		{widgets.repo.FullName, GitHubIssuePlain}: {ID: "1001", Reason: "mention", UpdatedAt: fixtureTime, LastReadAt: &read,
			Subject:    GHThreadSubject{Title: widgets.issues[0].Title, Type: "Issue", URL: fmt.Sprintf("%s/issues/%d", widgets.apiURL(), GitHubIssuePlain)},
			Repository: widgets.repo},
		{widgets.repo.FullName, GitHubPull}: {ID: "1002", Unread: true, Reason: "review_requested", UpdatedAt: fixtureTime,
			Subject:    GHThreadSubject{Title: widgets.pulls[GitHubPull].Title, Type: "PullRequest", URL: fmt.Sprintf("%s/pulls/%d", widgets.apiURL(), GitHubPull)},
			Repository: widgets.repo},
	}
	g.nextThread = 2
}

// graphql answers the connector's closing issue document (github_links.go), the viewer's login for a document that
// selects viewer, and a GraphQL error for anything else: the fake has no schema, only what the connector and the raw
// tier's tests ask.
func (g *GitHub) graphql(c *ghCall) {
	var body struct {
		Query         string         `json:"query"`
		OperationName string         `json:"operationName"`
		Variables     map[string]any `json:"variables"`
	}
	dec := json.NewDecoder(c.r.Body)
	dec.UseNumber()
	if err := dec.Decode(&body); err != nil || body.Query == "" {
		writeJSON(c.w, http.StatusBadRequest, map[string]any{"message": "Problems parsing JSON"})
		return
	}
	if body.OperationName == "KelsoPullClosingIssues" { // connector 1.11.0 (github_links.go)
		g.closingIssues(c, body.Variables)
		return
	}
	if strings.Contains(body.Query, "viewer") {
		writeJSON(c.w, http.StatusOK, map[string]any{"data": map[string]any{"viewer": map[string]any{"login": c.user.Login}}})
		return
	}
	writeJSON(c.w, http.StatusOK, map[string]any{"data": nil, "errors": []any{map[string]any{"message": "unsupported by the fake"}}})
}
