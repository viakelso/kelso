package linear

import (
	"viakelso.com/kelso/connectors/kit"
)

// Links between items (1.10.0; 09 Links between items): an issue's attachments, the links to other services' items
// (a pull request, a merge request, a Slack thread, a document) that an integration or a person attached to the
// issue, so a client can tell that a Linear issue and another service's item are about the same work.
//
//	POST /graphql   IssueAttachments: issue(id:) { attachments(first:, after:) }
//
// Pages of up to maxChildPage (250), Linear's largest. The uploads an issue references are linear.issue.uploads
// (download.go); this read lists every attachment, whatever its URL.

// docIssueAttachments reads a page of an issue's attachments.
var docIssueAttachments = doc{name: "IssueAttachments", text: `query IssueAttachments($id: String!, $first: Int!, $after: String) {
issue(id: $id) { id identifier team { key } attachments(first: $first, after: $after) {
nodes { id url title subtitle sourceType createdAt updatedAt creator { id name } } ` + pageFields + ` } } }`}

type lnAttachment struct {
	ID         string `json:"id"`
	URL        string `json:"url"`
	Title      string `json:"title"`
	Subtitle   string `json:"subtitle"`
	SourceType string `json:"sourceType"`
	CreatedAt  string `json:"createdAt"`
	UpdatedAt  string `json:"updatedAt"`
	Creator    *lnRef `json:"creator"`
}

// IssueAttachment is one attachment of an issue: the linked item's URL, its title and subtitle as the integration or
// person that attached it wrote them, and the integration's source type (github, gitlab, slack, …; Linear's own
// vocabulary, which an API client may set). Creator is the Linear user who attached it; an integration's attachment
// may have none. An integration syncs the texts from the external item, written by its own authors, so the field
// map gives them no author: they are never trusted.
type IssueAttachment struct {
	ID         string  `json:"id"`
	URL        string  `json:"url"`
	Title      string  `json:"title"`
	Subtitle   string  `json:"subtitle,omitempty"`
	SourceType string  `json:"source_type,omitempty"`
	Creator    *Person `json:"creator,omitempty"`
	CreatedAt  string  `json:"created_at,omitempty" kelso:"view=standard"`
	UpdatedAt  string  `json:"updated_at,omitempty" kelso:"view=standard"`
}

func projectAttachment(a lnAttachment) IssueAttachment {
	return IssueAttachment{ID: a.ID, URL: a.URL, Title: a.Title, Subtitle: a.Subtitle, SourceType: a.SourceType,
		Creator: person(a.Creator), CreatedAt: stamp(a.CreatedAt), UpdatedAt: stamp(a.UpdatedAt)}
}

// AttachmentPage is a page of one issue's attachments. Issue and Team name the issue (Team scopes the page for data
// rules).
type AttachmentPage struct {
	Issue string            `json:"issue"`
	Team  string            `json:"team"`
	Items []IssueAttachment `json:"items"`
	Next  string            `json:"next,omitempty"`
	kit.PageState
}

// --- linear.issue.attachment.list ---

// IssueAttachmentListIn lists an issue's attachments.
type IssueAttachmentListIn struct {
	kit.PageInput
	IssueRef
	kit.View
}

// IssueAttachmentList lists an issue's attachments in Linear's order. An identifier whose team key is no longer the
// issue's is not_found.
var IssueAttachmentList = kit.Op[IssueAttachmentListIn, AttachmentPage]{
	ID: "linear.issue.attachment.list", Version: 1, Title: "List an issue's attachments",
	Summary:    "List attachments of Linear issue {issue}",
	Targets:    issueTargets,
	RuleFields: func(in IssueAttachmentListIn) map[string][]string { return issueRuleFields(in.Issue) },
	Run: func(ctx kit.Ctx, in IssueAttachmentListIn) (AttachmentPage, error) {
		var raw struct {
			Issue *struct {
				Team        lnKey                    `json:"team"`
				Attachments connection[lnAttachment] `json:"attachments"`
			} `json:"issue"`
		}
		vars := pageVars(in.PageInput, 50, maxChildPage, map[string]any{"id": in.Issue})
		if err := gql(ctx, docIssueAttachments, vars, &raw); err != nil {
			return AttachmentPage{}, err
		}
		if raw.Issue == nil {
			return AttachmentPage{}, &kit.Error{Class: kit.ErrNotFound, Message: "entity not found"}
		}
		team := teamOf(in.Issue)
		if raw.Issue.Team.Key != team {
			return AttachmentPage{}, moved
		}
		page := AttachmentPage{Issue: in.Issue, Team: team, Items: make([]IssueAttachment, 0, len(raw.Issue.Attachments.Nodes)), Complete: true}
		for _, a := range raw.Issue.Attachments.Nodes {
			page.Items = append(page.Items, projectAttachment(a))
		}
		page.Next = raw.Issue.Attachments.PageInfo.rest(&page.PageState)
		return page, nil
	},
}
