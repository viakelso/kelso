package confluence

// Attachments: list, get, download (25 Files) and upload (25 Uploads).
//
//	atlassian.confluence.attachment.list       a page's attachments (v2)
//	atlassian.confluence.attachment.get        one attachment of a page (v2); the download's metadata step
//	atlassian.confluence.attachment.download   one attachment's bytes, as metadata, inline text or a handle
//	atlassian.confluence.attachment.upload     attach a staged file to a page (v1: v2 has no upload)
//
// The download's metadata step is a declared op read of atlassian.confluence.attachment.get, which checks the page
// is in the space and the attachment is on the page (not_found otherwise); its binding is "metadata", so the file
// is the one that read named. The file step is GET /content/{page}/child/attachment/{attachment}/download on v1,
// which Confluence Cloud answers with a redirect to Atlassian's media host (api.media.atlassian.com, the manifest's
// cred: none file host), where the broker follows without the credential. An attachment's bytes change with its
// version under the same id, so the version is part of the fingerprint.
//
// An upload refuses a file name the page already has (Confluence's own answer to the v1 POST): replacing an
// attachment's bytes for everyone who reads the page is not what "attach a file" says, so it is not done silently.

import (
	"errors"
	"strconv"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// ItemTypePage is the item type of an attachment's page (kit.FileItem).
const ItemTypePage = "atlassian.confluence.page"

// errBadAttachment refuses a target value that is not an attachment id.
var errBadAttachment = errors.New("confluence: not an attachment id")

// CanonicalAttachment canonicalises an attachment id: "att" and decimal digits without leading zeros.
func CanonicalAttachment(_ kit.Ctx, v string) (string, error) {
	n, ok := strings.CutPrefix(strings.ToLower(v), "att")
	if !ok {
		return "", errBadAttachment
	}
	id, err := canonicalID(n)
	if err != nil {
		return "", errBadAttachment
	}
	return "att" + id, nil
}

var attachmentTargets = kit.Targets{"space": CanonicalSpace, "page": CanonicalPage, "attachment": CanonicalAttachment}

// Attachment is the projection of an attachment. Name is the uploader's file name (free text); Size the byte count
// Confluence stores; Version its version (the bytes change with it).
type Attachment struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Size     *int64 `json:"size,omitempty"`
	Type     string `json:"type,omitempty"`
	Version  int    `json:"version,omitempty"`
	AuthorID string `json:"author_id,omitempty"`
	Created  string `json:"created,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

type jAttachment struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	PageID    string   `json:"pageId"`
	MediaType string   `json:"mediaType"`
	FileSize  *int64   `json:"fileSize"`
	CreatedAt string   `json:"createdAt"`
	Comment   string   `json:"comment"`
	Version   jVersion `json:"version"`
}

func projectAttachment(a jAttachment) (Attachment, bool) {
	id, err := CanonicalAttachment(nil, a.ID)
	if err != nil || id != a.ID {
		return Attachment{}, false // not an attachment id: nothing an op could name
	}
	out := Attachment{ID: id, Name: a.Title, Type: kit.NormalizeMediaType(a.MediaType), Version: a.Version.Number,
		AuthorID: a.Version.AuthorID, Created: a.CreatedAt, Comment: a.Comment}
	if a.FileSize != nil && *a.FileSize >= 0 {
		s := *a.FileSize
		out.Size = &s
	}
	return out, true
}

// Attachments is a page of one page's attachments.
type Attachments struct {
	SpaceID string       `json:"space_id"`
	PageID  string       `json:"page_id"`
	Items   []Attachment `json:"items"`
	Next    string       `json:"next,omitempty"`
	kit.PageState
}

// AttachmentListIn lists a page's attachments.
type AttachmentListIn struct {
	kit.PageInput
	PageRef
}

// AttachmentList lists the attachments of a page in a space (after the space check).
var AttachmentList = kit.Op[AttachmentListIn, Attachments]{
	ID: "atlassian.confluence.attachment.list", Version: 1, Title: "List a page's attachments",
	Summary: "List the attachments of Confluence page {page} in space {space}",
	Targets: pageTargets,
	Run: func(ctx kit.Ctx, in AttachmentListIn) (Attachments, error) {
		if err := cloudOnly(ctx); err != nil {
			return Attachments{}, err
		}
		if _, err := getPage(ctx, in.PageRef, kit.FieldsMinimal); err != nil {
			return Attachments{}, err
		}
		var raw struct {
			Results []jAttachment `json:"results"`
			Links   links         `json:"_links"`
		}
		err := do(ctx, request(ctx, "GET", "/pages/{page}/attachments", kit.Path(in.Page), kit.Query("limit", pageLimit(in.Limit)),
			kit.QueryIf("cursor", in.Cursor)), &raw)
		if err != nil {
			return Attachments{}, err
		}
		out := Attachments{SpaceID: in.Space, PageID: in.Page, Items: make([]Attachment, 0, len(raw.Results)), Complete: true}
		for _, a := range raw.Results {
			att, ok := projectAttachment(a)
			if !ok {
				out.Withhold() // not an attachment id: nothing an op could name
				continue
			}
			out.Items = append(out.Items, att)
		}
		if out.Next, err = cursorOf(raw.Links.Next); err != nil {
			return Attachments{}, err
		}
		return out, nil
	},
}

// AttachmentRef names one attachment of a page in a space.
type AttachmentRef struct {
	PageRef
	Attachment string `json:"attachment" kelso:"summary,target" doc:"Attachment id (att and digits, as atlassian.confluence.attachment.list returns it)." jsonschema:"minLength=4,maxLength=22,pattern=^att[1-9][0-9]*$"`
}

// AttachmentGetIn reads one attachment.
type AttachmentGetIn struct {
	AttachmentRef
}

// PageAttachment is one attachment with the page and space it is on.
type PageAttachment struct {
	SpaceID string `json:"space_id"`
	PageID  string `json:"page_id"`
	Attachment
}

// AttachmentGet reads one attachment of a page in a space: the page must be in the space and the attachment on the
// page, or it is not_found.
var AttachmentGet = kit.Op[AttachmentGetIn, PageAttachment]{
	ID: "atlassian.confluence.attachment.get", Version: 1, Title: "Get an attachment",
	Summary: "Read attachment {attachment} of Confluence page {page} in space {space}",
	Targets: attachmentTargets,
	Run: func(ctx kit.Ctx, in AttachmentGetIn) (PageAttachment, error) {
		if err := cloudOnly(ctx); err != nil {
			return PageAttachment{}, err
		}
		if _, err := getPage(ctx, in.PageRef, kit.FieldsMinimal); err != nil {
			return PageAttachment{}, err
		}
		var a jAttachment
		if err := do(ctx, request(ctx, "GET", "/attachments/{attachment}", kit.Path(in.Attachment)), &a); err != nil {
			return PageAttachment{}, err
		}
		att, ok := projectAttachment(a)
		if !ok || a.PageID != in.Page || att.ID != in.Attachment {
			return PageAttachment{}, &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "attachment not found on that page"}
		}
		return PageAttachment{SpaceID: in.Space, PageID: in.Page, Attachment: att}, nil
	},
}

// AttachmentDownloadIn names the attachment to download and how to deliver it.
type AttachmentDownloadIn struct {
	AttachmentRef
	kit.DeliverField
}

// AttachmentDownload downloads one attachment of a page (the file's comment). Its metadata step reads the
// attachment (atlassian.confluence.attachment.get as a declared op read), which refuses an attachment that isn't on
// the page or a page outside the space; an answer naming another one is file_not_in_target ("page").
var AttachmentDownload = kit.Op[AttachmentDownloadIn, kit.FileResult]{
	ID: "atlassian.confluence.attachment.download", Version: 1, Title: "Download an attachment",
	Summary: "Download attachment {attachment} of Confluence page {page} in space {space}",
	Targets: attachmentTargets,
	Run: func(ctx kit.Ctx, in AttachmentDownloadIn) (kit.FileResult, error) {
		if err := cloudOnly(ctx); err != nil {
			return kit.FileResult{}, err
		}
		var a PageAttachment
		if err := kit.ReadOp(ctx, AttachmentGet.ID, AttachmentGetIn{AttachmentRef: in.AttachmentRef}, &a); err != nil {
			return kit.FileResult{}, err
		}
		if a.SpaceID != in.Space || a.PageID != in.Page || a.ID != in.Attachment {
			return kit.FileResult{}, &kit.ErrNotInTarget{Field: "page"}
		}
		meta := kit.FileMeta{Name: a.Name, Size: -1, Type: a.Type, Author: a.AuthorID,
			Item: &kit.FileItem{Type: ItemTypePage, ID: a.PageID}, Version: strconv.Itoa(a.Version)}
		if a.Size != nil {
			meta.Size = *a.Size
		}
		// No Accept: the download answers the file's own type.
		req := ctx.Request("GET", "/content/{page}/child/attachment/{attachment}/download", kit.Path(in.Page, in.Attachment))
		d, err := kit.Download(ctx, req, meta)
		if err != nil {
			return kit.FileResult{}, err
		}
		return d.Result, nil
	},
}

// --- atlassian.confluence.attachment.upload ---

// AttachmentUploadIn attaches a staged file to a page.
type AttachmentUploadIn struct {
	PageRef
	kit.FileField
}

// AttachmentUploaded is what Confluence stored.
type AttachmentUploaded struct {
	SpaceID     string        `json:"space_id"`
	PageID      string        `json:"page_id"`
	Attachments []Attachment  `json:"attachments"`
	Truncated   kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// jUploaded is one attachment of the v1 upload answer.
type jUploaded struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	Extensions struct {
		MediaType string `json:"mediaType"`
		FileSize  *int64 `json:"fileSize"`
	} `json:"extensions"`
	Version struct {
		Number int    `json:"number"`
		When   string `json:"when"`
		By     struct {
			AccountID string `json:"accountId"`
		} `json:"by"`
	} `json:"version"`
}

// AttachmentUpload attaches a file to a page: one multipart POST with the part named file and X-Atlassian-Token:
// no-check (Confluence's CSRF guard). The page is read first (the space check), as for every write.
var AttachmentUpload = kit.Op[AttachmentUploadIn, AttachmentUploaded]{
	ID: "atlassian.confluence.attachment.upload", Version: 1, Title: "Attach a file to a page",
	Summary: "Attach a file to Confluence page {page} in space {space}",
	Targets: pageTargets,
	Preview: func(ctx kit.Ctx, in AttachmentUploadIn) (kit.Preview, error) {
		_, page, err := describePage(ctx, in.PageRef)
		if err != nil {
			return kit.Preview{}, err
		}
		p := kit.Preview{Text: "Attach a file to " + page}
		if st, err := kit.StageOf(ctx); err == nil {
			p.Text += ": " + untrusted(st.Name, maxPreviewName) + " (" + strconv.FormatInt(st.Size, 10) + " bytes, " + st.Type + ")"
		}
		p.RiskNotes = []string{"Visible to everyone who can view the page; a file name the page already has is refused, not replaced."}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in AttachmentUploadIn) (AttachmentUploaded, error) {
		if err := cloudOnly(ctx); err != nil {
			return AttachmentUploaded{}, err
		}
		if _, err := writablePage(ctx, in.PageRef, kit.FieldsMinimal); err != nil {
			return AttachmentUploaded{}, err
		}
		st, err := kit.StageOf(ctx)
		if err != nil {
			return AttachmentUploaded{}, err
		}
		prefix, suffix, ctype := kit.Multipart("file", st.Name, st.Type, nil)
		resp, err := kit.Upload(ctx, request(ctx, "POST", "/content/{page}/child/attachment", kit.Path(in.Page),
			kit.Header("X-Atlassian-Token", "no-check")), kit.UploadBody{Prefix: prefix, Suffix: suffix, ContentType: ctype})
		if err != nil {
			return AttachmentUploaded{}, err
		}
		if se := ErrorFor(resp, now(ctx)); se != nil {
			return AttachmentUploaded{}, se
		}
		var got struct {
			Results []jUploaded `json:"results"`
		}
		if err := kit.Decode(ctx, resp, &got); err != nil {
			return AttachmentUploaded{}, err
		}
		out := AttachmentUploaded{SpaceID: in.Space, PageID: in.Page, Attachments: make([]Attachment, 0, len(got.Results))}
		for _, a := range got.Results {
			att, ok := projectAttachment(jAttachment{ID: a.ID, Title: a.Title, MediaType: a.Extensions.MediaType,
				FileSize: a.Extensions.FileSize, CreatedAt: a.Version.When,
				Version: jVersion{Number: a.Version.Number, AuthorID: a.Version.By.AccountID}})
			if ok {
				out.Attachments = append(out.Attachments, att)
			}
		}
		if len(out.Attachments) < len(got.Results) {
			out.Truncated.Cut("attachments", len(got.Results)) // an answer without an attachment id, nothing an op could name
		}
		return out, nil
	},
}
