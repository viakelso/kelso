// Package example is a small connector written the way first-party connectors are: typed ops on connectors/kit and
// a manifest. It runs against the GitHub fake of conformance/fakes and exists to test the conformance kit; it is not
// a product connector and is never registered in the gateway's catalog. Like a real connector, it imports only
// connectors/kit and the standard library; its manifest.json is loaded only by its tests.
package example

import (
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// Connector returns the example connector's Go side.
func Connector() kit.Connector {
	return kit.Connector{ID: "example", Major: 1, Ops: []kit.AnyOp{UserGet, IssueGet, IssueList, IssueCommentCreate, RepoDelete}}
}

// lower canonicalises GitHub owners and repositories, which compare case-insensitively.
func lower(_ kit.Ctx, v string) (string, error) { return strings.ToLower(v), nil }

var repoTargets = kit.Targets{"owner": lower, "repo": lower}

// --- service shapes (what the GitHub REST API returns) ---

type ghUser struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
}

type ghLabel struct {
	Name string `json:"name"`
}

type ghIssue struct {
	Number  int       `json:"number"`
	Title   string    `json:"title"`
	Body    string    `json:"body"`
	State   string    `json:"state"`
	User    ghUser    `json:"user"`
	Labels  []ghLabel `json:"labels"`
	HTMLURL string    `json:"html_url"`
}

type ghComment struct {
	ID      int64  `json:"id"`
	Body    string `json:"body"`
	User    ghUser `json:"user"`
	HTMLURL string `json:"html_url"`
}

// --- example.user.get ---

// UserIn is the input of example.user.get.
type UserIn struct{}

// User is the account a credential belongs to.
type User struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
}

// UserGet reads the authenticated user.
var UserGet = kit.Op[UserIn, User]{
	ID: "example.user.get", Version: 1, Title: "Get the authenticated user", Summary: "Read the account of {connection}",
	Run: func(ctx kit.Ctx, _ UserIn) (User, error) {
		var u ghUser
		if err := ctx.Do(ctx.Request("GET", "/user"), &u); err != nil {
			return User{}, err
		}
		return User(u), nil
	},
}

// --- example.issue.get ---

// RepoIn names a repository.
type RepoIn struct {
	Owner string `json:"owner" kelso:"summary,target" doc:"Repository owner (user or organisation)" jsonschema:"minLength=1,maxLength=39"`
	Repo  string `json:"repo" kelso:"summary,target" doc:"Repository name" jsonschema:"minLength=1,maxLength=100"`
}

// IssueIn names an issue.
type IssueIn struct {
	RepoIn
	Number int `json:"number" kelso:"summary,target" doc:"Issue number" jsonschema:"minimum=1"`
	kit.View
}

// Issue is the projection of an issue.
type Issue struct {
	Number int      `json:"number"`
	Title  string   `json:"title"`
	State  string   `json:"state"`
	Author string   `json:"author"`
	Body   string   `json:"body,omitempty" kelso:"view=standard"`
	Labels []string `json:"labels,omitempty" kelso:"view=standard"`
	URL    string   `json:"url,omitempty" kelso:"view=full"`
}

func project(is ghIssue) Issue {
	out := Issue{Number: is.Number, Title: is.Title, State: is.State, Author: is.User.Login, Body: is.Body, URL: is.HTMLURL}
	for _, l := range is.Labels {
		out.Labels = append(out.Labels, l.Name)
	}
	return out
}

// IssueGet reads one issue.
var IssueGet = kit.Op[IssueIn, Issue]{
	ID: "example.issue.get", Version: 1, Title: "Get an issue", Summary: "Read issue {owner}/{repo}#{number}",
	Targets: repoTargets,
	Run: func(ctx kit.Ctx, in IssueIn) (Issue, error) {
		var is ghIssue
		err := ctx.Do(ctx.Request("GET", "/repos/{owner}/{repo}/issues/{number}", kit.Path(in.Owner, in.Repo, in.Number),
			kit.Header("Accept", "application/vnd.github+json")), &is)
		if err != nil {
			return Issue{}, err
		}
		return project(is), nil
	},
}

// --- example.issue.list ---

// IssueListIn lists a repository's issues.
type IssueListIn struct {
	kit.PageInput
	RepoIn
	State string `json:"state,omitempty" kelso:"summary" doc:"open (default), closed or all" jsonschema:"enum=open|closed|all"`
}

// IssueSummary is one item of a list.
type IssueSummary struct {
	Number int    `json:"number"`
	Title  string `json:"title"`
	State  string `json:"state"`
	Author string `json:"author"`
}

// IssueList lists issues, newest first, with sealed cursors over GitHub's page numbers.
var IssueList = kit.Op[IssueListIn, kit.Page[IssueSummary]]{
	ID: "example.issue.list", Version: 1, Title: "List issues", Summary: "List {state} issues of {owner}/{repo}",
	Targets: repoTargets,
	Run: func(ctx kit.Ctx, in IssueListIn) (kit.Page[IssueSummary], error) {
		resp, err := ctx.DoRaw(ctx.Request("GET", "/repos/{owner}/{repo}/issues", kit.Path(in.Owner, in.Repo),
			kit.QueryIf("state", in.State), kit.Query("per_page", kit.Limit(in.Limit, 30, 100)), kit.QueryIf("page", in.Cursor)))
		if err != nil {
			return kit.Page[IssueSummary]{}, err
		}
		var raw []ghIssue
		if err := kit.Decode(ctx, resp, &raw); err != nil {
			return kit.Page[IssueSummary]{}, err
		}
		page := kit.Page[IssueSummary]{Items: make([]IssueSummary, 0, len(raw)), Complete: true}
		for _, is := range raw {
			page.Items = append(page.Items, IssueSummary{Number: is.Number, Title: is.Title, State: is.State, Author: is.User.Login})
		}
		if q, ok := kit.LinkNext(resp.Header); ok && q.Get("page") != "" {
			page.Next, page.Complete = q.Get("page"), false
		}
		return page, nil
	},
}

// --- example.issue.comment.create ---

// CommentIn is a new comment.
type CommentIn struct {
	RepoIn
	Number int    `json:"number" kelso:"summary,target" doc:"Issue or pull request number" jsonschema:"minimum=1"`
	Body   string `json:"body" kelso:"summary_trim=60,free_text" doc:"Comment text (Markdown)" jsonschema:"minLength=1,maxLength=65536"`
}

// Comment is the projection of a comment.
type Comment struct {
	ID     int64  `json:"id"`
	Author string `json:"author"`
	Body   string `json:"body"`
	URL    string `json:"url"`
}

// IssueCommentCreate comments on an issue or pull request.
var IssueCommentCreate = kit.Op[CommentIn, Comment]{
	ID: "example.issue.comment.create", Version: 1, Title: "Comment on an issue or pull request",
	Summary: `Comment on {owner}/{repo}#{number}: "{body|trim:60}"`,
	Targets: repoTargets,
	Preview: func(_ kit.Ctx, in CommentIn) (kit.Preview, error) {
		p := kit.Change("", in.Body)
		p.RiskNotes = []string{"Visible to everyone who can read the repository."}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in CommentIn) (Comment, error) {
		var c ghComment
		err := ctx.Do(ctx.Request("POST", "/repos/{owner}/{repo}/issues/{number}/comments",
			kit.Path(in.Owner, in.Repo, in.Number), kit.JSON(map[string]string{"body": in.Body})), &c)
		if err != nil {
			return Comment{}, err
		}
		return Comment{ID: c.ID, Author: c.User.Login, Body: c.Body, URL: c.HTMLURL}, nil
	},
}

// --- example.repo.delete ---

// Deleted reports a deletion.
type Deleted struct {
	Deleted bool `json:"deleted"`
}

// RepoDelete deletes a repository (a floor op: destructive and irreversible).
var RepoDelete = kit.Op[RepoIn, Deleted]{
	ID: "example.repo.delete", Version: 1, Title: "Delete a repository", Summary: "Delete repository {owner}/{repo}",
	Targets: repoTargets,
	Preview: func(_ kit.Ctx, in RepoIn) (kit.Preview, error) {
		return kit.Preview{Text: "Deletes the repository and everything in it.", RiskNotes: []string{"Irreversible."}}, nil
	},
	Run: func(ctx kit.Ctx, in RepoIn) (Deleted, error) {
		if err := ctx.Do(ctx.Request("DELETE", "/repos/{owner}/{repo}", kit.Path(in.Owner, in.Repo)), nil); err != nil {
			return Deleted{}, err
		}
		return Deleted{Deleted: true}, nil
	},
}
