package fakes

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The lists of a whole repository (github.repo.activity.list): its comments and its review comments, by since, sort and
// direction as the issue list, and a repository a test writes into at times of its own.

// GHReviewComment is a comment on a line of a pull request's code.
type GHReviewComment struct {
	ID                int64  `json:"id"`
	ReviewID          int64  `json:"pull_request_review_id"`
	PullRequestURL    string `json:"pull_request_url"`
	Path              string `json:"path"`
	Body              string `json:"body"`
	User              GHUser `json:"user"`
	AuthorAssociation string `json:"author_association"`
	HTMLURL           string `json:"html_url"`
	CreatedAt         string `json:"created_at"`
	UpdatedAt         string `json:"updated_at"`
}

// loadGitHubReviewCommentFixtures adds a review comment to site's pull request.
func loadGitHubReviewCommentFixtures(g *GitHub) {
	site := g.repos[GitHubOrg+"/"+GitHubPublicRepo]
	for _, n := range sortedKeys(site.pulls) {
		site.addReviewComment(8840001, n, g.users[GitHubOtherLogin], "Does this still work in print?", fixtureTime)
		return
	}
}

func (rs *ghRepoState) addReviewComment(id int64, pull int, by GHUser, body, at string) {
	rs.reviewComments = append(rs.reviewComments, GHReviewComment{ID: id, PullRequestURL: fmt.Sprintf("%s/pulls/%d", rs.apiURL(), pull),
		Path: "main.go", Body: body, User: by, AuthorAssociation: "MEMBER", CreatedAt: at, UpdatedAt: at,
		HTMLURL: fmt.Sprintf("https://github.com/%s/pull/%d#discussion_r%d", rs.repo.FullName, pull, id)})
}

func (g *GitHub) listRepoComments(c *ghCall) {
	all := []GHComment{}
	for _, n := range sortedKeys(c.repo.comments) {
		all = append(all, c.repo.comments[n]...)
	}
	ghChanged(g, c, all, func(x GHComment) string { return x.CreatedAt }, func(x GHComment) string { return x.UpdatedAt })
}

func (g *GitHub) listRepoReviewComments(c *ghCall) {
	ghChanged(g, c, slices.Clone(c.repo.reviewComments), func(x GHReviewComment) string { return x.CreatedAt },
		func(x GHReviewComment) string { return x.UpdatedAt })
}

// ghChanged answers a list of a repository's items by since, sort and direction.
func ghChanged[T any](g *GitHub, c *ghCall, all []T, created, updated func(T) string) {
	since, ok := ghSince(c)
	if !ok {
		return
	}
	out := []T{}
	for _, x := range all {
		if g.changedSince(updated(x), since) {
			out = append(out, x)
		}
	}
	if g.newestFirst {
		slices.Reverse(out)
	}
	if ghSort(c, out, created, updated) {
		ghList(c, pageUpTo(c, out, cmp.Or(g.issuePage, 100)))
	}
}

// ghSince reads the since parameter; a bad one answers 422 and returns false.
func ghSince(c *ghCall) (time.Time, bool) {
	s := c.r.URL.Query().Get("since")
	if s == "" {
		return time.Time{}, true
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		ghError(c.w, http.StatusUnprocessableEntity, "Validation Failed")
	}
	return t, err == nil
}

// changedSince reports whether a list with since holds an item last updated at updated.
func (g *GitHub) changedSince(updated string, since time.Time) bool {
	t := ghTime(updated)
	return t.After(since) || t.Equal(since) && (!g.sinceExclusive || since.IsZero())
}

// SetSinceExclusive makes since leave out items of that very second: GitHub documents "after the given time".
func (g *GitHub) SetSinceExclusive(on bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sinceExclusive = on
}

// SetNewestFirst makes a sorted list give items of one second in the opposite order of their ids: GitHub documents none.
func (g *GitHub) SetNewestFirst(on bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.newestFirst = on
}

// Kinds of GitHubActivity.Write.
const (
	GitHubWriteIssue         = "issue"
	GitHubWritePull          = "pull"
	GitHubWriteComment       = "comment"
	GitHubWriteReviewComment = "review_comment"
	GitHubWriteReview        = "review"
	GitHubWriteDraft         = "draft" // a review its author hasn't submitted
)

// GitHubActivity is a repository a test writes into. Items go by their ids, a pull request by its id as an issue.
type GitHubActivity struct {
	g  *GitHub
	rs *ghRepoState
	// base are the numbers of an issue and a pull request for comments that no item is named for.
	base map[string]int
}

// Activity returns the repository <GitHubOrg>/<name>, emptied or new.
func (g *GitHub) Activity(name string) *GitHubActivity {
	g.AddRepo(name)
	g.mu.Lock()
	defer g.mu.Unlock()
	rs := g.repos[GitHubOrg+"/"+name]
	rs.issues, rs.comments, rs.pulls = nil, map[int][]GHComment{}, map[int]*GHPull{}
	rs.reviews, rs.reviewComments = map[int][]GHReview{}, nil
	return &GitHubActivity{g: g, rs: rs, base: map[string]int{}}
}

// Write adds an item with size bytes of text, written at at, and returns its id. on is the issue or pull request that a
// comment, review comment or review belongs to, whose time of change it moves; 0 for one of the repository's own. An unknown
// kind writes nothing and returns 0.
func (a *GitHubActivity) Write(kind string, on int64, at time.Time, size int) int64 {
	a.g.mu.Lock()
	defer a.g.mu.Unlock()
	now, body := at.UTC().Format(time.RFC3339), strings.Repeat("x", size)
	user := a.g.users[GitHubOtherLogin]
	if kind == GitHubWriteIssue || kind == GitHubWritePull {
		return a.add(kind, body, now).ID
	}
	is := a.issue(on)
	if is == nil {
		of := GitHubWritePull
		if kind == GitHubWriteComment {
			of = GitHubWriteIssue
		}
		if a.base[of] == 0 {
			a.base[of] = a.add(of, "", now).Number
		}
		is = a.rs.issues[slices.IndexFunc(a.rs.issues, func(x *GHIssue) bool { return x.Number == a.base[of] })]
	}
	a.rs.touch(is, now)
	id := a.g.id()
	switch kind {
	case GitHubWriteComment:
		a.rs.comments[is.Number] = append(a.rs.comments[is.Number], GHComment{ID: id, Body: body, User: user, CreatedAt: now,
			UpdatedAt: now, IssueURL: fmt.Sprintf("%s/issues/%d", a.rs.apiURL(), is.Number)})
	case GitHubWriteReviewComment:
		a.rs.addReviewComment(id, is.Number, user, body, now)
	case GitHubWriteReview:
		a.rs.reviews[is.Number] = append(a.rs.reviews[is.Number], GHReview{ID: id, User: user, State: "COMMENTED", Body: body,
			SubmittedAt: now})
	case GitHubWriteDraft:
		a.rs.reviews[is.Number] = append(a.rs.reviews[is.Number], GHReview{ID: id, User: user, State: "PENDING", Body: body})
	default:
		return 0
	}
	return id
}

func (a *GitHubActivity) add(kind, body, now string) *GHIssue {
	n := 1
	for _, is := range a.rs.issues {
		n = max(n, is.Number+1)
	}
	is := &GHIssue{ID: a.g.id(), RepositoryURL: a.rs.apiURL(), Number: n, Title: "Title " + strconv.Itoa(n), Body: body, State: "open",
		User: a.g.users[GitHubOtherLogin], Labels: []GHLabel{}, Assignees: []GHUser{}, CreatedAt: now, UpdatedAt: now}
	if kind == GitHubWritePull {
		is.PullRequest = &GHPullRef{URL: fmt.Sprintf("%s/pulls/%d", a.rs.apiURL(), n)}
		a.rs.pulls[n] = &GHPull{ID: a.g.id(), Number: n, Title: is.Title, State: "open", User: is.User, CreatedAt: now, UpdatedAt: now}
	}
	a.rs.issues = append(a.rs.issues, is)
	return is
}

func (a *GitHubActivity) issue(id int64) *GHIssue {
	for _, is := range a.rs.issues {
		if is.ID == id {
			return is
		}
	}
	return nil
}

// Edit changes the text of an item at at. A review has no time of its own that shows it: its pull request's moves.
func (a *GitHubActivity) Edit(id int64, at time.Time) {
	a.g.mu.Lock()
	defer a.g.mu.Unlock()
	now := at.UTC().Format(time.RFC3339)
	if is := a.issue(id); is != nil {
		is.Body += " (edited)"
		a.rs.touch(is, now)
	}
	for _, is := range a.rs.issues {
		for i := range a.rs.comments[is.Number] {
			if c := &a.rs.comments[is.Number][i]; c.ID == id {
				c.Body, c.UpdatedAt = c.Body+" (edited)", now
			}
		}
		for i := range a.rs.reviews[is.Number] {
			if r := &a.rs.reviews[is.Number][i]; r.ID == id {
				r.Body += " (edited)"
				a.rs.touch(is, now)
			}
		}
	}
	for i := range a.rs.reviewComments {
		if c := &a.rs.reviewComments[i]; c.ID == id {
			c.Body, c.UpdatedAt = c.Body+" (edited)", now
		}
	}
}

// Changed returns the time of the last change of every item that shows one, by its id: of all but the reviews.
func (a *GitHubActivity) Changed() map[int64]string {
	a.g.mu.Lock()
	defer a.g.mu.Unlock()
	out := map[int64]string{}
	for _, is := range a.rs.issues {
		out[is.ID] = is.UpdatedAt
		for _, c := range a.rs.comments[is.Number] {
			out[c.ID] = c.UpdatedAt
		}
	}
	for _, c := range a.rs.reviewComments {
		out[c.ID] = c.UpdatedAt
	}
	return out
}

// Remove deletes an item, an issue or pull request with everything below it. It moves no time.
func (a *GitHubActivity) Remove(id int64) {
	a.g.mu.Lock()
	defer a.g.mu.Unlock()
	if is := a.issue(id); is != nil {
		suffix := "/pulls/" + strconv.Itoa(is.Number)
		a.rs.issues = slices.DeleteFunc(a.rs.issues, func(x *GHIssue) bool { return x == is })
		delete(a.rs.comments, is.Number)
		delete(a.rs.reviews, is.Number)
		delete(a.rs.pulls, is.Number)
		a.rs.reviewComments = slices.DeleteFunc(a.rs.reviewComments, func(c GHReviewComment) bool {
			return strings.HasSuffix(c.PullRequestURL, suffix)
		})
		return
	}
	for n := range a.rs.comments {
		a.rs.comments[n] = slices.DeleteFunc(a.rs.comments[n], func(c GHComment) bool { return c.ID == id })
	}
	for n := range a.rs.reviews {
		a.rs.reviews[n] = slices.DeleteFunc(a.rs.reviews[n], func(r GHReview) bool { return r.ID == id })
	}
	a.rs.reviewComments = slices.DeleteFunc(a.rs.reviewComments, func(c GHReviewComment) bool { return c.ID == id })
}
