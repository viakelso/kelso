package github

import (
	"strconv"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

type ghLabel struct {
	Name string `json:"name"`
}

type ghIssue struct {
	ID                int64     `json:"id"`
	RepositoryURL     string    `json:"repository_url"`
	Number            int       `json:"number"`
	Title             string    `json:"title"`
	Body              *string   `json:"body"`
	State             string    `json:"state"`
	StateReason       *string   `json:"state_reason"`
	User              ghUser    `json:"user"`
	AuthorAssociation string    `json:"author_association"`
	Labels            []ghLabel `json:"labels"`
	Assignees         []ghUser  `json:"assignees"`
	Comments          int       `json:"comments"`
	PullRequest       *struct{} `json:"pull_request"`
	HTMLURL           string    `json:"html_url"`
	CreatedAt         string    `json:"created_at"`
	UpdatedAt         string    `json:"updated_at"`
	ClosedAt          *string   `json:"closed_at"`
	// ParentIssueURL is the REST URL of the issue's parent (sub-issues), null for an issue without one.
	ParentIssueURL *string `json:"parent_issue_url"`
	// SubIssuesSummary counts the issue's sub-issues; GitHub answers it with zeros for an issue without any.
	SubIssuesSummary *ghSubIssues `json:"sub_issues_summary"`
	Milestone        *ghMilestone `json:"milestone"`
}

// ghMilestone is an issue's milestone.
type ghMilestone struct {
	Number int    `json:"number"`
	Title  string `json:"title"`
}

// ghSubIssues is an issue's sub_issues_summary.
type ghSubIssues struct {
	Total            int `json:"total"`
	Completed        int `json:"completed"`
	PercentCompleted int `json:"percent_completed"`
}

type ghComment struct {
	ID                int64  `json:"id"`
	IssueURL          string `json:"issue_url"`
	Body              string `json:"body"`
	User              ghUser `json:"user"`
	AuthorAssociation string `json:"author_association"`
	HTMLURL           string `json:"html_url"`
	CreatedAt         string `json:"created_at"`
	UpdatedAt         string `json:"updated_at"`
}

// Issue kinds: GitHub lists pull requests among issues.
const (
	KindIssue = "issue"
	KindPull  = "pr"
)

// Issue is the projection of an issue (or of a pull request read as an issue).
type Issue struct {
	// ID is GitHub's id of the issue: unique across GitHub and kept through renames and transfers (the item
	// identity). A pull request read as an issue has its issue's id, not the pull request's.
	ID int64 `json:"id"`
	// Repo is the repository, "owner/name" in lower case.
	Repo   string `json:"repo"`
	Number int    `json:"number"`
	Kind   string `json:"kind"` // KindIssue or KindPull
	Title  string `json:"title"`
	State  string `json:"state"`
	// StateReason is why it was closed (completed, not_planned) or reopened.
	StateReason string `json:"state_reason,omitempty"`
	Author      string `json:"author"`
	// AuthorAssociation is the author's relation to the repository (OWNER, MEMBER, COLLABORATOR, CONTRIBUTOR, NONE…).
	AuthorAssociation string   `json:"author_association,omitempty"`
	Labels            []string `json:"labels"`
	Assignees         []string `json:"assignees,omitempty" kelso:"view=standard"`
	Comments          int      `json:"comments"`
	Body              string   `json:"body,omitempty" kelso:"view=standard"`
	URL               string   `json:"url,omitempty" kelso:"view=full"`
	CreatedAt         string   `json:"created_at,omitempty" kelso:"view=full"`
	UpdatedAt         string   `json:"updated_at,omitempty"`
	ClosedAt          string   `json:"closed_at,omitempty" kelso:"view=full"`
	// Parent is the issue's parent issue (sub-issues), which may be in another repository of the same owner.
	Parent *IssueLink `json:"parent,omitempty"`
	// SubIssues counts the issue's sub-issues, absent for an issue without any.
	SubIssues *SubIssues `json:"sub_issues,omitempty"`
	// Milestone is the issue's milestone (its number, what github.issue.update takes, and title), absent for none.
	Milestone *Milestone `json:"milestone,omitempty" kelso:"view=standard"`
}

// Milestone names a milestone of the issue's repository.
type Milestone struct {
	Number int    `json:"number"`
	Title  string `json:"title"`
}

// IssueLink names another issue: its repository ("owner/name", lower case) and number.
type IssueLink struct {
	Repo   string `json:"repo"`
	Number int    `json:"number"`
}

// SubIssues is GitHub's count of an issue's sub-issues: all of them, the closed ones, and the share closed in
// percent, as GitHub computes it.
type SubIssues struct {
	Total            int `json:"total"`
	Completed        int `json:"completed"`
	PercentCompleted int `json:"percent_completed"`
}

// issueLinkFromURL is the issue a REST issue URL names (https://api.github.com/repos/o/r/issues/12, or under GitHub
// Enterprise Server's /api/v3), or nil for anything else.
func issueLinkFromURL(u *string) *IssueLink {
	if u == nil {
		return nil
	}
	i := strings.LastIndex(*u, "/issues/") // the last: an owner or a repository may be named "issues"
	if i < 0 {
		return nil
	}
	head := (*u)[:i]
	repo := repoFromURL(head)
	n, err := strconv.Atoi((*u)[i+len("/issues/"):])
	if repo == "" || err != nil || n < 1 || strings.Count(head[strings.Index(head, "/repos/"):], "/") != 3 {
		return nil
	}
	return &IssueLink{Repo: repo, Number: n}
}

func projectIssue(is ghIssue, repo string) Issue {
	out := Issue{ID: is.ID, Repo: repo, Number: is.Number, Kind: KindIssue, Title: is.Title, State: is.State, Author: is.User.Login,
		AuthorAssociation: is.AuthorAssociation, Labels: make([]string, 0, len(is.Labels)), Comments: is.Comments,
		URL: is.HTMLURL, CreatedAt: is.CreatedAt, UpdatedAt: is.UpdatedAt}
	if is.PullRequest != nil {
		out.Kind = KindPull
	}
	if is.StateReason != nil {
		out.StateReason = *is.StateReason
	}
	if is.Body != nil {
		out.Body = *is.Body
	}
	if is.ClosedAt != nil {
		out.ClosedAt = *is.ClosedAt
	}
	for _, l := range is.Labels {
		out.Labels = append(out.Labels, l.Name)
	}
	for _, a := range is.Assignees {
		out.Assignees = append(out.Assignees, a.Login)
	}
	out.Parent = issueLinkFromURL(is.ParentIssueURL)
	if m := is.Milestone; m != nil {
		out.Milestone = &Milestone{Number: m.Number, Title: m.Title}
	}
	if s := is.SubIssuesSummary; s != nil && s.Total > 0 {
		out.SubIssues = &SubIssues{Total: s.Total, Completed: s.Completed, PercentCompleted: s.PercentCompleted}
	}
	return out
}

// IssueSummary is one issue of a list: the body only with fields=full.
type IssueSummary struct {
	ID        int64    `json:"id"`
	Repo      string   `json:"repo"`
	Number    int      `json:"number"`
	Kind      string   `json:"kind"`
	Title     string   `json:"title"`
	State     string   `json:"state"`
	Author    string   `json:"author"`
	Labels    []string `json:"labels"`
	Comments  int      `json:"comments"`
	UpdatedAt string   `json:"updated_at,omitempty" kelso:"view=standard"`
	Body      string   `json:"body,omitempty" kelso:"view=full"`
	URL       string   `json:"url,omitempty" kelso:"view=full"`
	// Parent and SubIssues are as on Issue: the parent issue (sub-issues) and the count of sub-issues.
	Parent    *IssueLink `json:"parent,omitempty"`
	SubIssues *SubIssues `json:"sub_issues,omitempty"`
}

// --- github.issue.list ---

// IssueListIn lists a repository's issues.
type IssueListIn struct {
	kit.PageInput
	RepoRef
	kit.View
	State  string   `json:"state,omitempty" kelso:"summary" doc:"open (default), closed or all." jsonschema:"enum=open|closed|all"`
	Labels []string `json:"labels,omitempty" kelso:"summary" doc:"Only issues with all of these labels (no commas), at most the connection's max_items." jsonschema:"minLength=1,maxLength=50,pattern=^[^\\x2C]+$"`
}

// IssueList lists a repository's issues and pull requests, most recently created first. Pull requests are listed
// too (kind "pr"), so the manifest declares that it covers github.pull.list. With fields=full the bodies are
// returned; a page of 100 long bodies can exceed the connector's 4 MiB response cap, so a full listing should ask
// for fewer items.
var IssueList = kit.Op[IssueListIn, kit.Page[IssueSummary]]{
	ID: "github.issue.list", Version: 1, Title: "List issues", Summary: "List issues of {owner}/{name}",
	Targets: repoTargets, RuleFields: func(in IssueListIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in IssueListIn) (kit.Page[IssueSummary], error) {
		if err := checkItems(ctx, "labels", len(in.Labels)); err != nil {
			return kit.Page[IssueSummary]{}, err
		}
		opts := append(pageQuery(in.PageInput, 30), in.path(), kit.QueryIf("state", in.State),
			kit.QueryIf("labels", strings.Join(in.Labels, ",")))
		resp, err := doRaw(ctx, request(ctx, "GET", "/repos/{owner}/{name}/issues", opts...))
		if err != nil {
			return kit.Page[IssueSummary]{}, err
		}
		var raw []ghIssue
		if err := decode(ctx, resp, &raw); err != nil {
			return kit.Page[IssueSummary]{}, err
		}
		page := kit.Page[IssueSummary]{Items: make([]IssueSummary, 0, len(raw)), Complete: true}
		for _, r := range raw {
			page.Items = append(page.Items, summarizeIssue(projectIssue(r, in.full())))
		}
		page.Next = nextPage(resp)
		return page, nil
	},
}

// summarizeIssue is an issue as a list shows it.
func summarizeIssue(is Issue) IssueSummary {
	return IssueSummary{ID: is.ID, Repo: is.Repo, Number: is.Number, Kind: is.Kind, Title: is.Title, State: is.State,
		Author: is.Author, Labels: is.Labels, Comments: is.Comments, UpdatedAt: is.UpdatedAt, Body: is.Body, URL: is.URL,
		Parent: is.Parent, SubIssues: is.SubIssues}
}

// --- github.issue.get ---

// IssueRef names an issue or pull request.
type IssueRef struct {
	RepoRef
	Number int `json:"number" kelso:"summary,target" doc:"Issue or pull request number." jsonschema:"minimum=1,maximum=2147483647"`
}

// IssueIn reads an issue.
type IssueIn struct {
	IssueRef
	kit.View
}

// IssueGet reads one issue. A pull request number reads the pull request as an issue (kind "pr"), so the manifest
// declares that it covers github.pull.get.
var IssueGet = kit.Op[IssueIn, Issue]{
	ID: "github.issue.get", Version: 1, Title: "Get an issue", Summary: "Read issue {owner}/{name}#{number}",
	Targets: repoTargets, RuleFields: func(in IssueIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in IssueIn) (Issue, error) {
		var is ghIssue
		if err := do(ctx, request(ctx, "GET", "/repos/{owner}/{name}/issues/{number}", in.path(in.Number)), &is); err != nil {
			return Issue{}, err
		}
		return projectIssue(is, in.full()), nil
	},
}

// --- github.issue.sub_issue.list ---

// maxSubIssues is GitHub's limit of sub-issues per parent issue, and its largest page: one page always holds them
// all. "You can add up to 100 sub-issues per parent issue" (docs.github.com, Adding sub-issues); list per_page
// "max 100" (REST, List sub-issues).
const maxSubIssues = 100

// SubIssueListIn lists an issue's sub-issues.
type SubIssueListIn struct {
	kit.PageInput
	IssueRef
	kit.View
}

// SubIssueList lists an issue's sub-issues in GitHub's order (the parent's priority order). The policy decided on
// the asked repository only (its targets), so a sub-issue in another repository of the same owner is withheld
// (omitted counts it), as Linear's other-team and Jira's other-project children are: its title and body would reach
// the caller under a decision that never named its repository. Its number is not lost: the child's own
// github.issue.get, decided on its repository, names the parent. An item whose repository GitHub doesn't name is
// withheld too. The parent issue's sub_issues count (github.issue.get) is GitHub's own progress count, across
// repositories.
var SubIssueList = kit.Op[SubIssueListIn, kit.Page[IssueSummary]]{
	ID: "github.issue.sub_issue.list", Version: 1, Title: "List sub-issues",
	Summary: "List sub-issues of {owner}/{name}#{number}",
	Targets: repoTargets, RuleFields: func(in SubIssueListIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in SubIssueListIn) (kit.Page[IssueSummary], error) {
		opts := []kit.RequestOption{kit.Query("per_page", kit.Limit(in.Limit, maxSubIssues, maxSubIssues)),
			kit.QueryIf("page", in.Cursor), in.path(in.Number)}
		resp, err := doRaw(ctx, request(ctx, "GET", "/repos/{owner}/{name}/issues/{number}/sub_issues", opts...))
		if err != nil {
			return kit.Page[IssueSummary]{}, err
		}
		var raw []ghIssue
		if err := decode(ctx, resp, &raw); err != nil {
			return kit.Page[IssueSummary]{}, err
		}
		page := kit.Page[IssueSummary]{Items: make([]IssueSummary, 0, len(raw)), Complete: true}
		for _, r := range raw {
			repo := repoFromURL(r.RepositoryURL)
			if repo == "" || repo != in.full() {
				page.Withhold() // another repository's issue (or none named): outside what the policy decided on
				continue
			}
			page.Items = append(page.Items, summarizeIssue(projectIssue(r, repo)))
		}
		page.Next = nextPage(resp)
		return page, nil
	},
}

// --- github.issue.parent.get ---

// IssueParentGet reads an issue's parent issue (sub-issues) in the same repository. An issue without a parent is
// not_found, as GitHub answers it. A parent in another repository of the same owner is not_found too, with fixed
// text that says so: the policy decided on the asked repository only, so the parent's text is read with
// github.issue.get on the repository the child's parent field names, under that repository's rules. A parent whose
// repository GitHub doesn't name is not_found.
var IssueParentGet = kit.Op[IssueIn, Issue]{
	ID: "github.issue.parent.get", Version: 1, Title: "Get an issue's parent",
	Summary: "Read the parent issue of {owner}/{name}#{number}",
	Targets: repoTargets, RuleFields: func(in IssueIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in IssueIn) (Issue, error) {
		var is ghIssue
		if err := do(ctx, request(ctx, "GET", "/repos/{owner}/{name}/issues/{number}/parent", in.path(in.Number)), &is); err != nil {
			return Issue{}, err
		}
		repo := repoFromURL(is.RepositoryURL)
		if repo == "" {
			return Issue{}, &kit.Error{Class: kit.ErrNotFound, Message: "the parent issue names no repository"}
		}
		if repo != in.full() {
			return Issue{}, parentElsewhere()
		}
		return projectIssue(is, repo), nil
	},
}

// parentElsewhere is github.issue.parent.get's answer for a parent in another repository: fixed text, naming
// nothing the child's own read (its parent field) doesn't.
func parentElsewhere() error {
	return &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: msgParentElsewhere, Reason: msgParentElsewhere}
}

const msgParentElsewhere = "the parent issue is in another repository: github.issue.get names it in parent; read it there"

// --- github.issue.create ---

// IssueCreateIn is a new issue.
type IssueCreateIn struct {
	RepoRef
	Title     string   `json:"title" kelso:"summary_trim=60,free_text" doc:"Issue title." jsonschema:"minLength=1,maxLength=256"`
	Body      string   `json:"body,omitempty" kelso:"free_text" doc:"Issue text (Markdown)." jsonschema:"maxLength=65536"`
	Labels    []string `json:"labels,omitempty" doc:"Labels to set, at most the connection's max_items; GitHub ignores labels the caller may not set." jsonschema:"minLength=1,maxLength=50"`
	Assignees []string `json:"assignees,omitempty" doc:"Logins to assign, in lower case, at most 10 (GitHub's limit); GitHub notifies them." jsonschema:"maxItems=10,minLength=1,maxLength=39,pattern=^[a-z0-9][a-z0-9-]*$"`
}

type ghIssueCreate struct {
	Title     string   `json:"title"`
	Body      string   `json:"body,omitempty"`
	Labels    []string `json:"labels,omitempty"`
	Assignees []string `json:"assignees,omitempty"`
}

// IssueCreate opens an issue.
var IssueCreate = kit.Op[IssueCreateIn, Issue]{
	ID: "github.issue.create", Version: 1, Title: "Open an issue", Summary: `Open an issue in {owner}/{name}: "{title|trim:60}"`,
	Targets: writeTargets(repoTargets), RuleFields: func(in IssueCreateIn) map[string][]string { return in.writeRuleFields() },
	Preview: func(ctx kit.Ctx, in IssueCreateIn) (kit.Preview, error) {
		if err := checkItems(ctx, "labels", len(in.Labels)); err != nil {
			return kit.Preview{}, err
		}
		p := kit.Change("", strings.TrimSpace(in.Title+"\n\n"+in.Body))
		p.Text = "New issue in " + in.full()
		if len(in.Labels) > 0 {
			p.Text += "\nLabels: " + untrustedList(in.Labels, maxPreviewRef)
		}
		if len(in.Assignees) > 0 {
			p.Text += "\nAssignees: " + logins(in.Assignees)
		}
		p.RiskNotes = []string{"Visible to everyone who can read the repository; GitHub notifies watchers and assignees."}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in IssueCreateIn) (Issue, error) {
		if err := checkItems(ctx, "labels", len(in.Labels)); err != nil {
			return Issue{}, err
		}
		body := ghIssueCreate{Title: in.Title, Body: in.Body, Labels: in.Labels, Assignees: in.Assignees}
		var is ghIssue
		if err := do(ctx, request(ctx, "POST", "/repos/{owner}/{name}/issues", in.path(), kit.JSON(body)), &is); err != nil {
			return Issue{}, err
		}
		if is.ID <= 0 || is.Number <= 0 {
			return Issue{}, kit.ErrUpstreamBody // a 2xx without the issue
		}
		return projectIssue(is, in.full()), nil
	},
}

// --- comments ---

// Comment is the projection of an issue or pull request comment.
type Comment struct {
	ID                int64  `json:"id"`
	Repo              string `json:"repo"` // "owner/name" in lower case
	Author            string `json:"author"`
	AuthorAssociation string `json:"author_association,omitempty"`
	Body              string `json:"body"`
	CreatedAt         string `json:"created_at,omitempty"`
	UpdatedAt         string `json:"updated_at,omitempty" kelso:"view=full"`
	URL               string `json:"url,omitempty" kelso:"view=full"`
}

func projectComment(c ghComment, repo string) Comment {
	return Comment{ID: c.ID, Repo: repo, Author: c.User.Login, AuthorAssociation: c.AuthorAssociation, Body: c.Body,
		CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt, URL: c.HTMLURL}
}

// IssueCommentListIn lists the comments on an issue or pull request.
type IssueCommentListIn struct {
	kit.PageInput
	IssueRef
	kit.View
}

// IssueCommentList lists the comments on an issue or pull request, oldest first. Review comments on a pull
// request's diff are not included.
var IssueCommentList = kit.Op[IssueCommentListIn, kit.Page[Comment]]{
	ID: "github.issue.comment.list", Version: 1, Title: "List comments on an issue or pull request",
	Summary: "List comments on {owner}/{name}#{number}",
	Targets: repoTargets, RuleFields: func(in IssueCommentListIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in IssueCommentListIn) (kit.Page[Comment], error) {
		opts := append(pageQuery(in.PageInput, 30), in.path(in.Number))
		resp, err := doRaw(ctx, request(ctx, "GET", "/repos/{owner}/{name}/issues/{number}/comments", opts...))
		if err != nil {
			return kit.Page[Comment]{}, err
		}
		var raw []ghComment
		if err := decode(ctx, resp, &raw); err != nil {
			return kit.Page[Comment]{}, err
		}
		page := kit.Page[Comment]{Items: make([]Comment, 0, len(raw)), Complete: true}
		for _, c := range raw {
			page.Items = append(page.Items, projectComment(c, in.full()))
		}
		page.Next = nextPage(resp)
		return page, nil
	},
}

// IssueCommentCreateIn is a new comment.
type IssueCommentCreateIn struct {
	IssueRef
	Body string `json:"body" kelso:"summary_trim=60,free_text" doc:"Comment text (Markdown)." jsonschema:"minLength=1,maxLength=65536"`
}

// IssueCommentCreate comments on an issue or pull request.
var IssueCommentCreate = kit.Op[IssueCommentCreateIn, Comment]{
	ID: "github.issue.comment.create", Version: 1, Title: "Comment on an issue or pull request",
	Summary: `Comment on {owner}/{name}#{number}: "{body|trim:60}"`,
	Targets: writeTargets(repoTargets), RuleFields: func(in IssueCommentCreateIn) map[string][]string { return in.writeRuleFields() },
	Preview: func(_ kit.Ctx, in IssueCommentCreateIn) (kit.Preview, error) {
		p := kit.Change("", in.Body)
		p.Text = "Comment on " + in.full() + "#" + strconv.Itoa(in.Number)
		p.RiskNotes = []string{"Visible to everyone who can read the repository; GitHub notifies the participants."}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in IssueCommentCreateIn) (Comment, error) {
		var c ghComment
		err := do(ctx, request(ctx, "POST", "/repos/{owner}/{name}/issues/{number}/comments", in.path(in.Number),
			kit.JSON(map[string]string{"body": in.Body})), &c)
		if err != nil {
			return Comment{}, err
		}
		return projectComment(c, in.full()), nil
	},
}
