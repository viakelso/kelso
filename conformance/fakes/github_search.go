package fakes

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// GitHub search, CI state and review creation: the issue search
// API (GET /search/issues), a commit's combined status (GET …/commits/{ref}/status), its check runs
// (GET …/commits/{ref}/check-runs) and creating a pull request review (POST …/pulls/{number}/reviews), modelled on
// GitHub's documented semantics:
//
//   - Search reads only the qualifiers the connector sends (is:/type: issue|pr, is:/state: open|closed, involves:,
//     author:, assignee:, review-requested:, mentions: with a login or @me, and updated:>=<RFC 3339>); any other
//     term, a free text word included, answers 422 here, so a connector that sends one fails its tests. GitHub
//     searches the repositories the token can read; results carry repository_url and, for pull requests,
//     pull_request; incomplete_results is false; sort=updated with order=asc|desc sorts by updated_at. involves:
//     is author, assignee, mentioned in the body or a comment, or commenter (GitHub's definition).
//   - A commit's combined status with no statuses has state "pending" and total_count 0, as GitHub answers; its
//     state is failure if any status is failure or error, else pending if any is pending, else success. A ref
//     that names no commit of the repository answers 422 ("No commit found for SHA"). Only full commit shas are
//     refs here (GitHub also takes branch and tag names).
//   - Reviews: event APPROVE, REQUEST_CHANGES or COMMENT (no event leaves a PENDING review); body is required for
//     REQUEST_CHANGES and COMMENT; the pull request's author can't approve or request changes on it; commit_id must
//     be a commit of the pull request or 422. The fake knows only the head, so any other commit_id answers 422 here,
//     while GitHub accepts an older commit of the pull request (the connector's moved-head check is what refuses
//     that; its tests use stubs for it). A review notifies the author. Auto-merge is shown (auto_merge), never run:
//     an approval doesn't merge here.

// GHStatus is one commit status.
type GHStatus struct {
	ID          int64  `json:"id"`
	State       string `json:"state"` // error, failure, pending, success
	Context     string `json:"context"`
	Description string `json:"description"`
	TargetURL   string `json:"target_url"`
	Creator     GHUser `json:"creator"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

// GHCheckRun is one check run.
type GHCheckRun struct {
	ID          int64          `json:"id"`
	Name        string         `json:"name"`
	HeadSHA     string         `json:"head_sha"`
	Status      string         `json:"status"`     // queued, in_progress, completed, …
	Conclusion  *string        `json:"conclusion"` // set once completed
	StartedAt   string         `json:"started_at"`
	CompletedAt *string        `json:"completed_at"`
	HTMLURL     string         `json:"html_url"`
	DetailsURL  string         `json:"details_url"`
	App         GHCheckApp     `json:"app"`
	Output      GHCheckOutput  `json:"output"`
	PullReqs    []GHPullRefNum `json:"pull_requests"`
}

// GHCheckApp is the app that runs a check.
type GHCheckApp struct {
	ID   int64  `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// GHCheckOutput is a check run's output.
type GHCheckOutput struct {
	Title   *string `json:"title"`
	Summary *string `json:"summary"`
}

// GHPullRefNum names a pull request a check run belongs to.
type GHPullRefNum struct {
	Number int `json:"number"`
}

// Fixtures for search, checks and reviews.
const (
	// GitHubSitePull is a pull request in the public repository "site" by GitHubOtherLogin that requests a review
	// from GitHubLogin, with auto-merge on; its head has a pending check run and no statuses.
	GitHubSitePull = 2
	// GitHubSitePullHead is its head sha.
	GitHubSitePullHead = "4444444444444444444444444444444444444444"
)

func loadGitHubGapFixtures(g *GitHub) {
	octo, other := g.users[GitHubLogin], g.users[GitHubOtherLogin]
	actions := GHCheckApp{ID: 15368, Slug: "github-actions", Name: "GitHub Actions"}
	ci := GHUser{ID: 583300, Login: "ci-bot", Type: "Bot"}
	for _, rs := range g.repos {
		rs.statuses, rs.checkRuns = map[string][]GHStatus{}, map[string][]GHCheckRun{}
	}
	widgets := g.repos[GitHubOrg+"/"+GitHubRepo]
	head := widgets.pulls[GitHubPull].Head.SHA
	failed, passed, title := "failure", "success", "2 problems"
	done := fixtureTime
	widgets.statuses[head] = []GHStatus{{ID: 8850001, State: "success", Context: "ci/build", Description: "Build passed",
		TargetURL: "https://ci.example.test/builds/1", Creator: ci, CreatedAt: fixtureTime, UpdatedAt: fixtureTime}}
	widgets.checkRuns[head] = []GHCheckRun{
		{ID: 8840001, Name: "test", HeadSHA: head, Status: "completed", Conclusion: &passed, StartedAt: fixtureTime, CompletedAt: &done,
			HTMLURL: "https://github.com/kelso-test/widgets/runs/8840001", App: actions, PullReqs: []GHPullRefNum{{GitHubPull}}},
		{ID: 8840002, Name: "lint", HeadSHA: head, Status: "completed", Conclusion: &failed, StartedAt: fixtureTime, CompletedAt: &done,
			HTMLURL: "https://github.com/kelso-test/widgets/runs/8840002", App: actions, Output: GHCheckOutput{Title: &title},
			PullReqs: []GHPullRefNum{{GitHubPull}}},
	}
	widgets.pulls[GitHubPull].RequestedReviewers = []GHUser{}

	site := g.repos[GitHubOrg+"/"+GitHubPublicRepo]
	n := GitHubSitePull
	is := &GHIssue{ID: 8800102, RepositoryURL: site.apiURL(), Number: n, Title: "Speed up the landing page", Body: "Inlines the critical CSS. @" + octo.Login + " could you review?",
		State: "open", User: other, Labels: []GHLabel{}, Assignees: []GHUser{}, CreatedAt: fixtureTime, UpdatedAt: fixtureTime,
		HTMLURL:     fmt.Sprintf("https://github.com/%s/pull/%d", site.repo.FullName, n),
		PullRequest: &GHPullRef{URL: fmt.Sprintf("%s/pulls/%d", site.apiURL(), n)}}
	site.issues = append(site.issues, is)
	site.pulls[n] = &GHPull{ID: 8820102, Number: n, Title: is.Title, Body: is.Body, State: "open", User: other, Mergeable: true,
		Head: GHRef{Ref: "fast-landing", SHA: GitHubSitePullHead, Repo: &site.repo}, Base: GHRef{Ref: "main", SHA: strings.Repeat("5", 40), Repo: &site.repo},
		RequestedReviewers: []GHUser{octo}, AutoMerge: &GHAutoMerge{EnabledBy: other, MergeMethod: "squash"},
		HTMLURL: is.HTMLURL, CreatedAt: fixtureTime, UpdatedAt: fixtureTime}
	site.checkRuns[GitHubSitePullHead] = []GHCheckRun{{ID: 8840101, Name: "test", HeadSHA: GitHubSitePullHead, Status: "in_progress",
		StartedAt: fixtureTime, HTMLURL: "https://github.com/kelso-test/site/runs/8840101", App: actions, PullReqs: []GHPullRefNum{{n}}}}
}

// --- search ---

// ghSearch is a parsed search query.
type ghSearch struct {
	kind, state string // "", "issue"/"pr"; "", "open"/"closed"
	people      map[string]string
	since       time.Time
}

// parseSearch parses the qualifiers the fake knows; any other term is an error.
func parseSearch(q, me string) (ghSearch, bool) {
	s := ghSearch{people: map[string]string{}}
	terms := strings.Fields(q)
	if len(terms) == 0 {
		return s, false
	}
	for _, t := range terms {
		k, v, ok := strings.Cut(t, ":")
		if !ok || v == "" {
			return s, false
		}
		switch k {
		case "is", "type", "state":
			switch {
			case (k == "is" || k == "type") && (v == "issue" || v == "pr"):
				s.kind = v
			case (k == "is" || k == "state") && (v == "open" || v == "closed"):
				s.state = v
			default:
				return s, false
			}
		case "involves", "author", "assignee", "review-requested", "mentions":
			if v == "@me" {
				v = me
			}
			s.people[k] = v
		case "updated":
			at, ok := strings.CutPrefix(v, ">=")
			t, err := time.Parse(time.RFC3339, at)
			if !ok || err != nil {
				return s, false
			}
			s.since = t
		default:
			return s, false
		}
	}
	return s, true
}

func mentions(text, login string) bool { return strings.Contains(text, "@"+login) }

// match reports whether an issue of rs matches the search.
func (s ghSearch) match(rs *ghRepoState, is *GHIssue) bool {
	pull := rs.pulls[is.Number]
	switch {
	case s.kind == "issue" && is.PullRequest != nil, s.kind == "pr" && is.PullRequest == nil:
		return false
	case s.state != "" && is.State != s.state:
		return false
	case !s.since.IsZero() && ghTime(is.UpdatedAt).Before(s.since):
		return false
	}
	assigned := func(login string) bool {
		return slices.ContainsFunc(is.Assignees, func(u GHUser) bool { return u.Login == login })
	}
	mentioned := func(login string) bool {
		return mentions(is.Body, login) || slices.ContainsFunc(rs.comments[is.Number], func(c GHComment) bool { return mentions(c.Body, login) })
	}
	for k, login := range s.people {
		var ok bool
		switch k {
		case "author":
			ok = is.User.Login == login
		case "assignee":
			ok = assigned(login)
		case "mentions":
			ok = mentioned(login)
		case "review-requested":
			ok = pull != nil && slices.ContainsFunc(pull.RequestedReviewers, func(u GHUser) bool { return u.Login == login })
		case "involves":
			ok = is.User.Login == login || assigned(login) || mentioned(login) ||
				slices.ContainsFunc(rs.comments[is.Number], func(c GHComment) bool { return c.User.Login == login })
		}
		if !ok {
			return false
		}
	}
	return true
}

// searchIssues is GET /search/issues over the repositories the caller can read (private ones only with the repo
// scope).
func (g *GitHub) searchIssues(c *ghCall) {
	q := c.r.URL.Query()
	s, ok := parseSearch(q.Get("q"), c.user.Login)
	if !ok {
		writeJSON(c.w, http.StatusUnprocessableEntity, map[string]any{"message": "Validation Failed",
			"errors": []map[string]string{{"resource": "Search", "field": "q", "code": "invalid"}}})
		return
	}
	out := []GHIssue{}
	for _, k := range sortedKeys(g.repos) {
		rs := g.repos[k]
		if rs.deleted || !slices.Contains(rs.access, c.user.Login) || rs.repo.Private && !slices.Contains(c.grant.Scopes, "repo") {
			continue
		}
		for _, is := range rs.issues {
			if s.match(rs, is) {
				out = append(out, *is)
			}
		}
	}
	switch q.Get("sort") {
	case "":
	case "updated":
		desc := q.Get("order") != "asc"
		slices.SortStableFunc(out, func(a, b GHIssue) int {
			if desc {
				return ghTime(b.UpdatedAt).Compare(ghTime(a.UpdatedAt))
			}
			return ghTime(a.UpdatedAt).Compare(ghTime(b.UpdatedAt))
		})
	default:
		ghError(c.w, http.StatusUnprocessableEntity, "Validation Failed")
		return
	}
	writeJSON(c.w, http.StatusOK, map[string]any{"total_count": len(out), "incomplete_results": false, "items": page(c, out)})
}

// --- commit status and check runs ---

// commitRef returns the full sha a ref names in the repository (the head of one of its pull requests or a sha with
// statuses or check runs), or answers 422.
func (c *ghCall) commitRef() (string, bool) {
	ref := c.r.PathValue("ref")
	known := c.repo.statuses[ref] != nil || c.repo.checkRuns[ref] != nil
	for _, p := range c.repo.pulls {
		known = known || p.Head.SHA == ref
	}
	if !known {
		ghError(c.w, http.StatusUnprocessableEntity, "No commit found for SHA: "+ref)
		return "", false
	}
	return ref, true
}

func (g *GitHub) combinedStatus(c *ghCall) {
	sha, ok := c.commitRef()
	if !ok {
		return
	}
	all := c.repo.statuses[sha]
	state := "pending"
	if len(all) > 0 {
		state = "success"
		for _, st := range all {
			switch st.State {
			case "failure", "error":
				state = "failure"
			case "pending":
				if state != "failure" {
					state = "pending"
				}
			}
		}
	}
	writeJSON(c.w, http.StatusOK, map[string]any{"state": state, "sha": sha, "total_count": len(all),
		"statuses": page(c, append([]GHStatus{}, all...)), "commit_url": fmt.Sprintf("%s/commits/%s", c.repo.apiURL(), sha)})
}

func (g *GitHub) checkRunList(c *ghCall) {
	sha, ok := c.commitRef()
	if !ok {
		return
	}
	all := c.repo.checkRuns[sha]
	writeJSON(c.w, http.StatusOK, map[string]any{"total_count": len(all), "check_runs": page(c, append([]GHCheckRun{}, all...))})
}

// SetCheckRun adds or replaces (by name) a check run on a commit of owner/repo, for tests of CI state.
func (g *GitHub) SetCheckRun(owner, repo string, run GHCheckRun) {
	g.mu.Lock()
	defer g.mu.Unlock()
	rs := g.repos[owner+"/"+repo]
	if rs == nil {
		return
	}
	runs := slices.DeleteFunc(rs.checkRuns[run.HeadSHA], func(r GHCheckRun) bool { return r.Name == run.Name })
	if run.ID == 0 {
		run.ID = g.id()
	}
	rs.checkRuns[run.HeadSHA] = append(runs, run)
}

// --- reviews ---

func (g *GitHub) createReview(c *ghCall) {
	var in struct {
		CommitID *string `json:"commit_id"`
		Body     string  `json:"body"`
		Event    string  `json:"event"`
	}
	if !c.needScope("repo") || !c.decode(&in) {
		return
	}
	p := g.findPull(c)
	if p == nil {
		return
	}
	invalid := func(msg string) {
		writeJSON(c.w, http.StatusUnprocessableEntity, map[string]any{"message": "Unprocessable Entity", "errors": []string{msg}})
	}
	state := ""
	switch in.Event {
	case "APPROVE":
		state = "APPROVED"
	case "REQUEST_CHANGES":
		state = "CHANGES_REQUESTED"
	case "COMMENT":
		state = "COMMENTED"
	case "":
		state = "PENDING"
	default:
		invalid("Invalid event")
		return
	}
	switch {
	case (in.Event == "REQUEST_CHANGES" || in.Event == "COMMENT") && strings.TrimSpace(in.Body) == "":
		invalid("Body is required for this event")
		return
	case p.User.Login == c.user.Login && in.Event == "APPROVE":
		invalid("Can not approve your own pull request")
		return
	case p.User.Login == c.user.Login && in.Event == "REQUEST_CHANGES":
		invalid("Can not request changes on your own pull request")
		return
	case in.CommitID != nil && *in.CommitID != p.Head.SHA:
		invalid("commit_id is not part of the pull request")
		return
	}
	now := g.now()
	r := GHReview{ID: g.id(), User: c.user, State: state, Body: in.Body, CommitID: p.Head.SHA}
	r.HTMLURL = fmt.Sprintf("https://github.com/%s/pull/%d#pullrequestreview-%d", c.repo.repo.FullName, p.Number, r.ID)
	if state != "PENDING" {
		r.SubmittedAt = now
		p.RequestedReviewers = slices.DeleteFunc(p.RequestedReviewers, func(u GHUser) bool { return u.Login == c.user.Login })
		for _, is := range c.repo.issues {
			if is.Number == p.Number {
				c.repo.touch(is, now)
				g.notify(c.repo, is, c.user.Login, in.Body, "", now)
			}
		}
	}
	c.repo.reviews[p.Number] = append(c.repo.reviews[p.Number], r)
	writeJSON(c.w, http.StatusOK, r)
}

// Reviews returns a pull request's reviews, for assertions after a write.
func (g *GitHub) Reviews(owner, repo string, number int) []GHReview {
	g.mu.Lock()
	defer g.mu.Unlock()
	if rs := g.repos[owner+"/"+repo]; rs != nil {
		return slices.Clone(rs.reviews[number])
	}
	return nil
}
