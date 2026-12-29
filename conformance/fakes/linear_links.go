package fakes

import (
	"net/http"
)

// The Linear fake's attachments as links between items (connector 1.10.0): the IssueAttachments query answers an
// issue's attachments (id, url, title, subtitle, sourceType, createdAt, updatedAt, creator), oldest first, paged by
// first and after. An integration's attachment may have no creator.

// LinearAttachmentPR is the id of ENG-1's pull request attachment, added by an integration (no creator).
var LinearAttachmentPR = linearID(8, 1)

// linkFixtures attaches a pull request (by an integration) and a document (by Bob) to ENG-1.
func (l *Linear) linkFixtures() {
	l.files.attachments = append(l.files.attachments,
		linearAttachment{ID: LinearAttachmentPR, Issue: LinearIssueEng1, URL: "https://github.com/kelso-test/widgets/pull/7",
			Title: "Fix the last chunk of an upload", Subtitle: "#7 by bob-builder", SourceType: "github", Created: linearAt(2, 3)},
		linearAttachment{ID: linearID(8, 2), Issue: LinearIssueEng1, URL: "https://docs.example.com/uploader", Creator: LinearBob,
			Title: "Uploader design notes", Created: linearAt(1, 4)},
	)
}

func (l *Linear) opIssueAttachments(w http.ResponseWriter, v linearVars, _ Grant) {
	is := l.issueByRef(v.str("id"))
	if is == nil || is.Trashed {
		linearNotFound(w, "Issue")
		return
	}
	var as []linearAttachment
	for _, a := range l.files.attachments {
		if a.Issue == is.ID {
			as = append(as, a)
		}
	}
	t := l.team(is.Team)
	linearData(w, "issue", map[string]any{"id": is.ID, "identifier": l.identifier(is),
		"team": map[string]any{"id": t.ID, "key": t.Key}, "attachments": linearPage(as, v, func(a linearAttachment) map[string]any {
			var sub, src any
			if a.Subtitle != "" {
				sub = a.Subtitle
			}
			if a.SourceType != "" {
				src = a.SourceType
			}
			return map[string]any{"id": a.ID, "url": a.URL, "title": a.Title, "subtitle": sub, "sourceType": src,
				"createdAt": linearTime(a.Created), "updatedAt": linearTime(a.Created), "creator": l.userRef(a.Creator)}
		})})
}
