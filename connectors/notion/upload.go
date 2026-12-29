package notion

import (
	"strconv"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// File uploads (docs/design/25-files.md, Uploads). notion.file.upload adds a staged file to the end of a
// page as a file, image or PDF block. After the page check (a declared read of notion.page.get, as for every write),
// three requests, Notion's single-part upload:
//
//  1. POST /file_uploads creates a pending file upload with the file's name and type;
//  2. POST /file_uploads/{id}/send takes the bytes as the multipart part file (the upload step);
//  3. PATCH /blocks/{page}/children appends a block whose content is the file upload, with an optional caption.
//
// A file upload that is sent and never attached (the append refused, the call cut) is never shown anywhere, and
// Notion drops it after an hour. Notion's single-part limit is 20 MB on paid plans and 5 MiB on the free plan,
// which Notion refuses itself.

// MaxUploadBytes is Notion's single-part upload limit.
const MaxUploadBytes = 20 << 20

// MaxCaption is a caption's limit (one rich text block's content).
const MaxCaption = 2000

// FileUploadIn adds a staged file to a page.
type FileUploadIn struct {
	PageRef
	Caption string `json:"caption,omitempty" kelso:"summary_trim=60,free_text" doc:"A caption under the file, plain text, up to 2000 characters." jsonschema:"maxLength=2000"`
	kit.FileField
}

// nFileUpload is Notion's file upload object.
type nFileUpload struct {
	Object string `json:"object"`
	ID     string `json:"id"`
	Status string `json:"status"`
}

// uploadBlockType is the block a file becomes: image for the image types Notion shows inline, pdf for PDFs, file
// otherwise.
func uploadBlockType(ctype string) string {
	switch ctype {
	case "image/png", "image/jpeg", "image/gif", "image/webp", "image/svg+xml", "image/heic", "image/tiff", "image/bmp":
		return "image"
	case "application/pdf":
		return "pdf"
	}
	return "file"
}

func checkUpload(in FileUploadIn) error {
	if in.Caption != "" && !bodyOK(in.Caption) {
		return invalid("caption: text, not blank, without control characters other than newline and tab")
	}
	if len([]rune(in.Caption)) > MaxCaption {
		return invalid("caption: at most 2000 characters")
	}
	return nil
}

// FileUpload adds a file to a page.
var FileUpload = kit.Op[FileUploadIn, AppendResult]{
	ID: "notion.file.upload", Version: 1, Title: "Add a file to a page",
	Summary: "Add a file to Notion page {page}", Targets: pageTargets,
	Preview: func(ctx kit.Ctx, in FileUploadIn) (kit.Preview, error) {
		if err := checkUpload(in); err != nil {
			return kit.Preview{}, err
		}
		text := "Add a file to " + target(in.PageRef)
		if st, err := kit.StageOf(ctx); err == nil {
			text = "Add a " + uploadBlockType(st.Type) + " block " + strconv.Quote(st.Name) + " (" + strconv.FormatInt(st.Size, 10) + " bytes, " + st.Type + ") to " + target(in.PageRef)
		}
		return kit.Preview{Text: text, After: in.Caption,
			RiskNotes: []string{"Everyone who can see the page can download the file, on the web too if the page is published."}}, nil
	},
	Run: func(ctx kit.Ctx, in FileUploadIn) (AppendResult, error) {
		if err := checkUpload(in); err != nil {
			return AppendResult{}, err
		}
		st, err := kit.StageOf(ctx)
		if err != nil {
			return AppendResult{}, err
		}
		if st.Size > MaxUploadBytes {
			return AppendResult{}, &kit.CallError{Code: problem.FileTooLarge, Reason: "Notion takes files up to 20 MB in one part"}
		}
		p, err := checkPageVia(ctx, PageGet.ID, in.PageRef)
		if err != nil {
			return AppendResult{}, err
		}
		var fu nFileUpload
		if err := do(ctx, request(ctx, "POST", "/file_uploads", kit.JSON(map[string]any{
			"mode": "single_part", "filename": st.Name, "content_type": st.Type})), &fu); err != nil {
			return AppendResult{}, err
		}
		if fu.Object != "file_upload" || !isID(fu.ID) || fu.Status != "pending" {
			return AppendResult{}, kit.ErrUpstreamBody
		}
		prefix, suffix, ctype := kit.Multipart("file", st.Name, st.Type, nil)
		resp, err := kit.Upload(ctx, request(ctx, "POST", "/file_uploads/{file_upload}/send", kit.Path(fu.ID)),
			kit.UploadBody{Prefix: prefix, Suffix: suffix, ContentType: ctype})
		if err != nil {
			return AppendResult{}, err
		}
		if se := ErrorFor(resp, now(ctx)); se != nil {
			return AppendResult{}, se
		}
		var sent nFileUpload
		if err := kit.Decode(ctx, resp, &sent); err != nil {
			return AppendResult{}, err
		}
		if sent.ID != fu.ID || sent.Status != "uploaded" {
			return AppendResult{}, kit.ErrUpstreamBody
		}
		t := uploadBlockType(st.Type)
		content := map[string]any{"type": "file_upload", "file_upload": map[string]any{"id": fu.ID}}
		if in.Caption != "" {
			content["caption"] = richText(in.Caption)
		}
		var raw nList[nBlock]
		if err := do(ctx, request(ctx, "PATCH", "/blocks/{block}/children", kit.Path(in.Page),
			kit.JSON(map[string]any{"children": []map[string]any{{"object": "block", "type": t, t: content}}})), &raw); err != nil {
			return AppendResult{}, err
		}
		out := AppendResult{PageID: in.Page, Database: pageDatabase(p), Blocks: make([]Block, 0, len(raw.Results))}
		for _, b := range raw.Results {
			if b.Object == "block" && isID(b.ID) {
				out.Blocks = append(out.Blocks, projectBlock(b))
			}
		}
		if len(out.Blocks) < len(raw.Results) {
			out.Truncated.Cut("blocks", len(raw.Results)) // not a block, or an id that can't go into a path
		}
		return out, nil
	},
}
