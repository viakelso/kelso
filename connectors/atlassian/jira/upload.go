package jira

import (
	"strconv"

	"viakelso.com/kelso/connectors/kit"
)

// File uploads (docs/design/25-files.md, Uploads). atlassian.jira.attachment.upload attaches a staged file to an
// issue: one multipart POST /issue/{issue}/attachments with the part named file and X-Atlassian-Token: no-check
// (Jira's CSRF guard for this endpoint). The issue is read first (the project check), as for every write.

// AttachmentUploadIn attaches a staged file to an issue.
type AttachmentUploadIn struct {
	IssueRef
	kit.FileField
}

// AttachmentUploaded is what Jira stored.
type AttachmentUploaded struct {
	ProjectID   string       `json:"project_id"`
	IssueID     string       `json:"issue_id"`
	Attachments []Attachment `json:"attachments"`
}

// AttachmentUpload attaches a file to an issue.
var AttachmentUpload = kit.Op[AttachmentUploadIn, AttachmentUploaded]{
	ID: "atlassian.jira.attachment.upload", Version: 1, Title: "Attach a file to an issue",
	Summary: "Attach a file to Jira issue {issue} in project {project}",
	Targets: issueTargets,
	Preview: func(ctx kit.Ctx, in AttachmentUploadIn) (kit.Preview, error) {
		_, issue, err := describeIssue(ctx, in.IssueRef)
		if err != nil {
			return kit.Preview{}, err
		}
		p := kit.Preview{Text: "Attach a file to " + issue}
		if st, err := kit.StageOf(ctx); err == nil {
			p.Text += ": " + untrusted(st.Name, maxPreviewName) + " (" + strconv.FormatInt(st.Size, 10) + " bytes, " +
				st.Type + ")"
		}
		p.RiskNotes = []string{"Visible to everyone who can browse the issue (on a service desk project, customers too)."}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in AttachmentUploadIn) (AttachmentUploaded, error) {
		if _, err := readIssue(ctx, in.IssueRef); err != nil {
			return AttachmentUploaded{}, err
		}
		st, err := kit.StageOf(ctx)
		if err != nil {
			return AttachmentUploaded{}, err
		}
		prefix, suffix, ctype := kit.Multipart("file", st.Name, st.Type, nil)
		resp, err := kit.Upload(ctx, request(ctx, "POST", "/issue/{issue}/attachments", kit.Path(in.Issue),
			kit.Header("X-Atlassian-Token", "no-check")), kit.UploadBody{Prefix: prefix, Suffix: suffix, ContentType: ctype})
		if err != nil {
			return AttachmentUploaded{}, err
		}
		if se := ErrorFor(resp, now(ctx)); se != nil {
			return AttachmentUploaded{}, se
		}
		var got []jAttachment
		if err := kit.Decode(ctx, resp, &got); err != nil {
			return AttachmentUploaded{}, err
		}
		out := AttachmentUploaded{ProjectID: in.Project, IssueID: in.Issue, Attachments: make([]Attachment, 0, len(got))}
		for _, a := range got {
			att := Attachment{ID: string(a.ID), Name: a.Filename, Type: kit.NormalizeMediaType(a.MimeType),
				Author: projectUser(a.Author), Created: a.Created}
			if a.Size != nil && *a.Size >= 0 {
				s := *a.Size
				att.Size = &s
			}
			out.Attachments = append(out.Attachments, att)
		}
		return out, nil
	},
}
