package jira

import (
	"viakelso.com/kelso/connectors/kit"
)

// Links between items (1.12.0; 09 Links between items): an issue's remote links, the links to other services' items
// (a merge request, a pull request, a document) that an integration or a person added to the issue, so a client can
// tell that a Jira issue and another service's item are about the same work.
//
//	GET /issue/{issue}              the project check
//	GET /issue/{issue}/remotelink   Get remote issue links (developer.atlassian.com, issue remote links)
//
// Jira answers every remote link of the issue in one response, without pages; the manifest's response cap bounds it.
// Links to other Jira issues (issue links) are not remote links and are not listed here.

// --- service shapes ---

type jRemoteLink struct {
	ID           int64  `json:"id"`
	GlobalID     string `json:"globalId"`
	Relationship string `json:"relationship"`
	Application  *struct {
		Type string `json:"type"`
		Name string `json:"name"`
	} `json:"application"`
	Object struct {
		URL     string `json:"url"`
		Title   string `json:"title"`
		Summary string `json:"summary"`
		Status  *struct {
			Resolved *bool `json:"resolved"`
		} `json:"status"`
	} `json:"object"`
}

// --- projections ---

// RemoteLink is one remote link of an issue: the linked item's URL and title, the relationship as the link names
// it ("mentioned in", "causes", …), and the application that added it (its type, such as com.github.integration,
// and name), when the link says. GlobalID is the id the adding application gave the link, when it gave one; Resolved
// is the linked item's resolved flag, when the link carries a status. All of it is the adding application's or
// person's text, which Jira doesn't attribute.
type RemoteLink struct {
	ID           int64  `json:"id"`
	URL          string `json:"url"`
	Title        string `json:"title"`
	Summary      string `json:"summary,omitempty"`
	Relationship string `json:"relationship,omitempty"`
	GlobalID     string `json:"global_id,omitempty"`
	AppType      string `json:"application_type,omitempty"`
	AppName      string `json:"application_name,omitempty"`
	Resolved     *bool  `json:"resolved,omitempty"`
}

// RemoteLinks are an issue's remote links.
type RemoteLinks struct {
	ProjectID string       `json:"project_id"`
	IssueID   string       `json:"issue_id"`
	Items     []RemoteLink `json:"items"`
}

func projectRemoteLink(l jRemoteLink) RemoteLink {
	out := RemoteLink{ID: l.ID, URL: l.Object.URL, Title: l.Object.Title, Summary: l.Object.Summary,
		Relationship: l.Relationship, GlobalID: l.GlobalID}
	if l.Application != nil {
		out.AppType, out.AppName = l.Application.Type, l.Application.Name
	}
	if l.Object.Status != nil {
		out.Resolved = l.Object.Status.Resolved
	}
	return out
}

// --- atlassian.jira.issue.remote_link.list ---

// IssueRemoteLinkListIn lists an issue's remote links.
type IssueRemoteLinkListIn struct {
	IssueRef
}

// IssueRemoteLinkList lists an issue's remote links in Jira's order, after the project check: an issue outside the
// named project is not_found.
var IssueRemoteLinkList = kit.Op[IssueRemoteLinkListIn, RemoteLinks]{
	ID: "atlassian.jira.issue.remote_link.list", Version: 1, Title: "List an issue's remote links",
	Summary: "List remote links of Jira issue {issue} in project {project}",
	Targets: issueTargets,
	Run: func(ctx kit.Ctx, in IssueRemoteLinkListIn) (RemoteLinks, error) {
		if _, err := checkIssue(ctx, in.IssueRef); err != nil {
			return RemoteLinks{}, err
		}
		var raw []jRemoteLink
		if err := do(ctx, request(ctx, "GET", "/issue/{issue}/remotelink", kit.Path(in.Issue)), &raw); err != nil {
			return RemoteLinks{}, err
		}
		out := RemoteLinks{ProjectID: in.Project, IssueID: in.Issue, Items: make([]RemoteLink, 0, len(raw))}
		for _, l := range raw {
			out.Items = append(out.Items, projectRemoteLink(l))
		}
		return out, nil
	},
}
