package github

import (
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// github.search.issues: the account's issues and pull requests across repositories, through GitHub's issue search
// (GET /search/issues). The query is built only from fixed arguments, never from caller text: one involvement
// qualifier about the account itself (involves:@me, review-requested:@me, author:@me, assignee:@me), and optionally
// the state, the type and an updated-since time, each from a closed set or a fixed pattern. There is no free query
// string, so the search can't be widened to other people, other repositories' text or GitHub's search syntax
// (OR, NOT, repo:, org:, in:body), and the request a policy approves says exactly what was asked.
//
// Like github.notification.list it takes no owner or repository, so it has no targets: a policy that allows by
// owner or repository doesn't allow it (07: a target rule fails closed), and allowing it shows the titles of the
// account's issues in every repository it can read. Repo-scoped data rules and locks apply to its items through
// the field map's scope.repo; an item without a valid repository is withheld, never returned unscoped.
//
// Because it reaches across every repository, it lives outside the github.issue.* namespace (a token constraint,
// ceiling or rule written for github.issue.* doesn't widen to it), declares no covers, and is explicit in the
// manifest: no preset allows it, only a rule the admin writes (any rule that matches it counts: its id, a glob such
// as github.* or *, or a kind-only rule). It is typed only, so the raw tier can't send a free query to its route. A deny of github.issue.list or github.pull.list does not
// reach it (covers aren't enforced by the policy evaluator); deny it by name.
//
// Rate limits. GitHub's search API has its own limit (30 requests a minute for a user, shared by every client of
// the account) and secondary limits that flag the whole token. A primary or secondary limit (a 403 or 429 with
// Retry-After, X-RateLimit-Remaining 0 or GitHub's secondary-limit message) answers rate_limited with GitHub's
// wait. Each call sends one request, which draws from the manifest's search rate group (GitHub's 30 a minute) at the
// broker, so paging through a query can't outrun it. An app should search at most every few seconds.
//
// GitHub returns at most 1,000 results per query and 100 a page; those are the only bounds of one query here. A
// page past which nothing more can be read while total_count says more exist (the 1,000 cap) is marked
// complete: false, as is a search GitHub reports incomplete_results for (it timed out), so a reconciler never takes
// a truncated listing as the whole.

// Involvement qualifiers: the account's relation to an issue or pull request.
const (
	InvolvesMe        = "involves"         // author, assignee, mentioned or commenter
	ReviewRequestedMe = "review-requested" // a review is requested from the account (pull requests only)
	AuthorMe          = "author"
	AssigneeMe        = "assignee"
)

// GitHub's bounds of one search query (see Rate limits above): 100 items a page, 1,000 results a query
// (https://docs.github.com/en/rest/search/search#about-search).
const (
	maxSearchPerPage = 100
	maxSearchResults = 1000
)

// SearchIssuesIn searches the account's issues and pull requests.
type SearchIssuesIn struct {
	kit.PageInput
	kit.View
	Involvement string `json:"involvement" kelso:"summary" doc:"The account's relation to the items: involves (author, assignee, mentioned or commenter), review-requested (pull requests whose review is requested from the account), author or assignee." jsonschema:"enum=involves|review-requested|author|assignee"`
	State       string `json:"state,omitempty" kelso:"summary" doc:"open or closed; both when empty." jsonschema:"enum=open|closed"`
	Type        string `json:"type,omitempty" kelso:"summary" doc:"issue or pr; both when empty." jsonschema:"enum=issue|pr"`
	Since       string `json:"since,omitempty" kelso:"summary" doc:"Only items updated at or after this time (RFC 3339, UTC: 2026-01-15T09:30:00Z)." jsonschema:"pattern=^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"`
}

// query renders the search query from the fixed arguments. Every value comes from an enum or the since pattern,
// so the query holds no caller text.
func (in SearchIssuesIn) query() string {
	q := []string{in.Involvement + ":@me"}
	if in.Type != "" {
		q = append(q, "is:"+in.Type)
	}
	if in.State != "" {
		q = append(q, "is:"+in.State)
	}
	if in.Since != "" {
		q = append(q, "updated:>="+in.Since)
	}
	return strings.Join(q, " ")
}

// valid checks the arguments again before the query is built: the schema already holds them to their enums
// and pattern, and this keeps a query from ever carrying other text if a caller skipped it.
func (in SearchIssuesIn) valid() bool {
	switch in.Involvement {
	case InvolvesMe, ReviewRequestedMe, AuthorMe, AssigneeMe:
	default:
		return false
	}
	if (in.State != "" && in.State != "open" && in.State != "closed") || (in.Type != "" && in.Type != KindIssue && in.Type != KindPull) {
		return false
	}
	return in.Since == "" || validSince(in.Since)
}

// validSince is the since pattern: YYYY-MM-DDTHH:MM:SSZ.
func validSince(s string) bool {
	if len(s) != 20 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' || s[19] != 'Z' {
		return false
	}
	for i := 0; i < 19; i++ {
		if i == 4 || i == 7 || i == 10 || i == 13 || i == 16 {
			continue
		}
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

type ghSearchResult struct {
	TotalCount        int       `json:"total_count"`
	IncompleteResults bool      `json:"incomplete_results"`
	Items             []ghIssue `json:"items"`
}

// searchPage is the page number a cursor names: 1 without one, 0 for a cursor that isn't a page GitHub can serve
// (a page that starts past its 1,000 results, at the smallest page of one item).
func searchPage(cursor string) int {
	if cursor == "" {
		return 1
	}
	if len(cursor) > 4 || strings.Trim(cursor, "0123456789") != "" {
		return 0
	}
	n, _ := strconv.Atoi(cursor)
	if n < 1 || n > maxSearchResults {
		return 0
	}
	return n
}

// errSearchCursor: a cursor past what GitHub serves of one query.
var errSearchCursor = &kit.CallError{Code: problem.InvalidInput, Reason: "the search cursor is past GitHub's 1,000 results"}

// SearchIssues searches the issues and pull requests the account is involved in, across the repositories it can
// read, most recently updated first. Items are issues as github.issue.list returns them (kind "pr" for a pull
// request, with its issue's id).
var SearchIssues = kit.Op[SearchIssuesIn, kit.Page[IssueSummary]]{
	ID: "github.search.issues", Version: 1, Title: "Search the account's issues and pull requests",
	Summary: "Search GitHub issues and pull requests ({involvement}) of {connection}",
	Run: func(ctx kit.Ctx, in SearchIssuesIn) (kit.Page[IssueSummary], error) {
		if !in.valid() {
			return kit.Page[IssueSummary]{}, &kit.CallError{Code: problem.InvalidInput, Reason: "the search arguments are outside their fixed sets"}
		}
		pg := searchPage(in.Cursor)
		if pg == 0 {
			return kit.Page[IssueSummary]{}, errSearchCursor
		}
		per := kit.Limit(in.Limit, 30, maxSearchPerPage)
		if (pg-1)*per >= maxSearchResults {
			return kit.Page[IssueSummary]{}, errSearchCursor // the page starts past what GitHub serves at this size
		}
		opts := []kit.RequestOption{kit.Query("per_page", per), kit.QueryIf("page", in.Cursor),
			kit.Query("q", in.query()), kit.Query("sort", "updated"), kit.Query("order", "desc")}
		resp, err := doRaw(ctx, request(ctx, "GET", "/search/issues", opts...))
		if err != nil {
			return kit.Page[IssueSummary]{}, err
		}
		var raw ghSearchResult
		if err := decode(ctx, resp, &raw); err != nil {
			return kit.Page[IssueSummary]{}, err
		}
		page := kit.Page[IssueSummary]{Items: make([]IssueSummary, 0, len(raw.Items)), Complete: true}
		if raw.IncompleteResults {
			page.Short(kit.IncompleteServiceTimeout) // GitHub's search timed out: it answered part of the results
		}
		for _, r := range raw.Items {
			repo := repoFromURL(r.RepositoryURL)
			if repo == "" {
				page.Withhold() // repo-scoped rules can't apply to an item without a repository
				continue
			}
			page.Items = append(page.Items, summarizeIssue(projectIssue(r, repo)))
		}
		if next := nextPage(resp); next != "" && searchPage(next) != 0 && pg*per < maxSearchResults {
			page.Next = next
		}
		// Nothing more can be read (no next page, or GitHub's 1,000 cap) while GitHub counts more.
		if page.Next == "" && (pg-1)*per+len(raw.Items) < raw.TotalCount {
			page.Short(kit.IncompleteServiceCap)
		}
		return page, nil
	},
}
