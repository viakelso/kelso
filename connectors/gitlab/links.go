package gitlab

import (
	"encoding/json"

	"viakelso.com/kelso/connectors/kit"
)

// Cross-item links (1.8.0; 09 Links between items): the issues a merge request closes when it merges, so a client
// can tell that a merge request and an issue are about the same work.
//
//	GET /projects/{project}/merge_requests/{iid}/closes_issues   List issues that close on merge (docs.gitlab.com/api/merge_requests)
//
// GitLab works the list out from the merge request's closing references ("Closes #12" in its description, the
// project's closing pattern) and from issues linked to close; it answers only issues the account can read. An issue
// may be in another project: such an issue is named by its ids only (id, iid, project_id), never by its text or
// URL, as gitlab.issue.parent.get names a parent, since the policy decided on the merge request's project only.
//
// A project that uses an external issue tracker (Jira, …) gets that tracker's issues in the list, as GitLab documents
// it: {"id": "PROJECT-123", "title": "..."}, a string id and no project. They are not GitLab issues, and are withheld
// (omitted counts them).

// ClosingIssue is an issue a merge request closes when it merges. Title, state, author and url are set only for an
// issue of the merge request's own project; an issue of another project carries its ids alone, which the caller
// reads with gitlab.issue.get on that project, under its rules.
type ClosingIssue struct {
	ID        int64  `json:"id"`
	IID       int64  `json:"iid"`
	ProjectID int64  `json:"project_id"`
	Title     string `json:"title,omitempty"`
	State     string `json:"state,omitempty"` // opened or closed
	Author    string `json:"author,omitempty"`
	URL       string `json:"url,omitempty"`
}

// ClosingIssuePage is a page of the issues one merge request closes. Project and IID name the merge request
// (Project scopes the page for data rules).
type ClosingIssuePage struct {
	Project int64          `json:"project"`
	IID     int64          `json:"iid"`
	Items   []ClosingIssue `json:"items"`
	Next    string         `json:"next,omitempty"`
	kit.PageState
}

// MRClosingIssueListIn lists the issues a merge request closes.
type MRClosingIssueListIn struct {
	kit.PageInput
	ItemRef
}

// MRClosingIssueList lists the issues a merge request closes when it merges, in GitLab's order.
var MRClosingIssueList = kit.Op[MRClosingIssueListIn, ClosingIssuePage]{
	ID: "gitlab.mr.closing_issue.list", Version: 1, Title: "List the issues a merge request closes",
	Summary: "List issues closed by " + mrKind.summary(),
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in MRClosingIssueListIn) (ClosingIssuePage, error) {
		opts := append(pageQuery(in.PageInput, 20), in.path())
		raw, next, err := list[json.RawMessage](ctx, ctx.Request("GET", mrKind.route("/closes_issues"), opts...))
		if err != nil {
			return ClosingIssuePage{}, err
		}
		page := ClosingIssuePage{Project: in.Project, IID: in.IID, Items: make([]ClosingIssue, 0, len(raw)), Next: next,
			Complete: next == ""}
		for _, r := range raw {
			var is glIssue
			if json.Unmarshal(r, &is) != nil || is.ID <= 0 || is.IID <= 0 || is.ProjectID <= 0 {
				// an external tracker's issue (a string id, no project): not a GitLab issue
				page.Withhold()
				continue
			}
			c := ClosingIssue{ID: is.ID, IID: is.IID, ProjectID: is.ProjectID}
			if is.ProjectID == in.Project {
				c.Title, c.State, c.Author, c.URL = is.Title, is.State, is.Author.Username, is.WebURL
			}
			page.Items = append(page.Items, c)
		}
		return page, nil
	},
}
