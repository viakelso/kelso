package jira

// File downloads (docs/design/25-files.md, Per connector): issue attachments.
//
//	atlassian.jira.attachment.list       an issue's attachments (name, size, type, uploader); the download's metadata step
//	atlassian.jira.attachment.download   one attachment of an issue, as metadata, inline text or a handle
//
// The download's target is the issue's project and the issue, as for every other issue op. Its metadata step is a
// declared op read of atlassian.jira.attachment.list (kit.ReadOp), which reads the issue with its attachment and project
// fields and refuses an issue outside the project (not_found, as the other issue ops). The binding is "metadata":
// the attachment must be listed on that issue, or the call is refused with file_not_in_target naming "issue",
// before any file step. Its file step is GET /attachment/content/{attachment} under the fence (REST API 2): Jira
// Cloud answers 303 to Atlassian's media host (api.media.atlassian.com, a cred: none file host in the manifest), to
// which the broker follows without the credential.
//
// Jira Data Center has no attachment content route under /rest/api/2/: it serves the bytes at
// /secure/attachment/{id}/{name}, outside the connector's fence. Reaching it needs a file host on the site's own
// host with the credential (cred: inject), which is a new major of the manifest (25 Compatibility), so in major 1
// the download refuses Data Center connections with upload_unsupported before any request. atlassian.jira.attachment.list
// works on both.

import (
	"bytes"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// attachmentFields are the issue fields the attachment list reads: the attachments and the project check.
const attachmentFields = "attachment,project"

// ItemTypeIssue is the item type of an attachment's issue (kit.FileItem).
const ItemTypeIssue = "atlassian.jira.issue"

// jID is an id Jira sends as a string ("10000"), or as a number on some Data Center versions.
type jID string

func (i *jID) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*i = jID(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*i = jID(n.String())
	return nil
}

// jAttachment is an attachment as the issue's attachment field lists it.
type jAttachment struct {
	ID       jID    `json:"id"`
	Filename string `json:"filename"`
	Author   *jUser `json:"author"`
	Created  string `json:"created"`
	Size     *int64 `json:"size"`
	MimeType string `json:"mimeType"`
}

// jAttachmentIssue is what atlassian.jira.attachment.list reads of the issue.
type jAttachmentIssue struct {
	ID     string `json:"id"`
	Key    string `json:"key"`
	Fields struct {
		Project    jProject      `json:"project"`
		Attachment []jAttachment `json:"attachment"`
	} `json:"fields"`
}

// Attachment is the projection of an attachment. Name is the uploader's file name (free text); Size the exact
// byte count Jira stores, absent when Jira gives none.
type Attachment struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Size    *int64 `json:"size,omitempty"`
	Type    string `json:"type,omitempty"`
	Author  *User  `json:"author,omitempty"`
	Created string `json:"created,omitempty"`
}

// Attachments is the projection of an issue's attachments.
type Attachments struct {
	IssueID   string        `json:"issue_id"`
	IssueKey  string        `json:"issue_key"`
	ProjectID string        `json:"project_id"`
	Items     []Attachment  `json:"items"`
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// --- atlassian.jira.attachment.list ---

// AttachmentListIn lists an issue's attachments.
type AttachmentListIn struct {
	IssueRef
}

// AttachmentList lists the attachments of an issue in a project. Jira lists every attachment of the issue in its
// attachment field, so there are no pages. An issue outside the project is not_found, as for the other issue ops.
var AttachmentList = kit.Op[AttachmentListIn, Attachments]{
	ID: "atlassian.jira.attachment.list", Version: 1, Title: "List an issue's attachments",
	Summary: "List the attachments of Jira issue {issue} in project {project}",
	Targets: issueTargets,
	Run: func(ctx kit.Ctx, in AttachmentListIn) (Attachments, error) {
		var is jAttachmentIssue
		err := do(ctx, request(ctx, "GET", "/issue/{issue}", kit.Path(in.Issue), kit.Query("fields", attachmentFields)), &is)
		if err != nil {
			return Attachments{}, err
		}
		if is.ID != in.Issue || is.Fields.Project.ID != in.Project {
			return Attachments{}, &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: msgOtherProject}
		}
		out := Attachments{IssueID: is.ID, IssueKey: is.Key, ProjectID: is.Fields.Project.ID,
			Items: make([]Attachment, 0, len(is.Fields.Attachment))}
		for _, a := range is.Fields.Attachment {
			id, err := canonicalID(string(a.ID))
			if err != nil || id != string(a.ID) {
				continue // not a Jira id: nothing an op could name
			}
			att := Attachment{ID: id, Name: a.Filename, Type: kit.NormalizeMediaType(a.MimeType),
				Author: projectUser(a.Author), Created: a.Created}
			if a.Size != nil && *a.Size >= 0 {
				s := *a.Size
				att.Size = &s
			}
			out.Items = append(out.Items, att)
		}
		if len(out.Items) < len(is.Fields.Attachment) {
			out.Truncated.Cut("items", len(is.Fields.Attachment))
		}
		return out, nil
	},
}

// --- atlassian.jira.attachment.download ---

// AttachmentDownloadIn names one attachment of an issue in a project.
type AttachmentDownloadIn struct {
	IssueRef
	Attachment string `json:"attachment" kelso:"summary,target" doc:"Attachment id (numeric, as atlassian.jira.attachment.list returns it)." jsonschema:"minLength=1,maxLength=18,pattern=^[1-9][0-9]*$"`
	kit.DeliverField
}

// AttachmentDownload downloads one attachment of an issue (Jira Cloud only; see the file's comment). Its metadata
// step lists the issue's attachments (atlassian.jira.attachment.list as a declared op read) and refuses an attachment the
// issue doesn't list with file_not_in_target ("issue"), so a target-scoped rule on the project or the issue holds
// for the file. The fingerprint is the size, the declared type and the creation time (Jira never replaces an
// attachment's bytes under its id).
var AttachmentDownload = kit.Op[AttachmentDownloadIn, kit.FileResult]{
	ID: "atlassian.jira.attachment.download", Version: 1, Title: "Download an attachment",
	Summary: "Download attachment {attachment} of Jira issue {issue} in project {project}",
	Targets: attachmentTargets,
	Run: func(ctx kit.Ctx, in AttachmentDownloadIn) (kit.FileResult, error) {
		if !Cloud(ctx.Connection()) {
			return kit.FileResult{}, errDataCenterDownload
		}
		var list Attachments
		if err := kit.ReadOp(ctx, AttachmentList.ID, AttachmentListIn{IssueRef: in.IssueRef}, &list); err != nil {
			return kit.FileResult{}, err
		}
		meta, ok := attachmentMeta(list, in)
		if !ok {
			return kit.FileResult{}, &kit.ErrNotInTarget{Field: "issue"}
		}
		// No Accept: the content route answers the file's own type.
		req := ctx.Request("GET", "/attachment/content/{attachment}", kit.Path(in.Attachment))
		d, err := kit.Download(ctx, req, meta)
		if err != nil {
			return kit.FileResult{}, err
		}
		return d.Result, nil
	},
}

// attachmentTargets are the download's targets: the issue's project and the issue, and the attachment id, which the
// approval's bind names (bind fields are input targets). Rules match the project and the issue; the binding makes
// them hold for the attachment.
var attachmentTargets = kit.Targets{"project": CanonicalProject, "issue": CanonicalIssue, "attachment": CanonicalAttachment}

// CanonicalAttachment canonicalises an attachment id (decimal digits without leading zeros).
func CanonicalAttachment(_ kit.Ctx, v string) (string, error) { return canonicalID(v) }

// errDataCenterDownload refuses a download on a Data Center connection (the file's comment).
var errDataCenterDownload = &kit.CallError{Code: problem.UploadUnsupported,
	Reason: "attachment downloads need Jira Cloud: Data Center serves attachments outside this connector's fence"}

// attachmentMeta finds in's attachment in the metadata step's answer: the answer must be the issue and project in
// asked for (the read op checked it; checked again here, against the targets the decision used) and list the
// attachment.
func attachmentMeta(list Attachments, in AttachmentDownloadIn) (kit.FileMeta, bool) {
	if list.IssueID != in.Issue || list.ProjectID != in.Project {
		return kit.FileMeta{}, false
	}
	for _, a := range list.Items {
		if a.ID != in.Attachment {
			continue
		}
		// No version: an attachment's bytes are immutable under its id, and created is rendered in the account's time
		// zone, so it would move without the bytes changing. The exact size and the type are the fingerprint.
		m := kit.FileMeta{Name: a.Name, Size: -1, Type: a.Type,
			Item: &kit.FileItem{Type: ItemTypeIssue, ID: list.IssueID, Key: list.IssueKey}}
		if a.Size != nil {
			m.Size = *a.Size
		}
		if a.Author != nil {
			m.Author = a.Author.ID
		}
		return m, true
	}
	return kit.FileMeta{}, false
}
