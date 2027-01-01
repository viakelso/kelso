package google

import (
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// Reading Drive through the tools of Google's Drive MCP server, for callers a provider's rule keeps off the API (kit.ByTool).

const (
	toolSearchFiles = "drive/search_files"
	toolGetFile     = "drive/get_file_metadata"
	toolReadFile    = "drive/read_file_content"

	// wholeText is how long a text came whole when it was tried (300,000 characters). Google says that a very large file's may be
	// incomplete, and gives no sign of it.
	wholeText = 300_000
)

// toolFile is a file as the tools return it.
type toolFile struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	MimeType string `json:"mimeType"`
	Parent   string `json:"parentId"`
	Owner    string `json:"owner"`
	Created  string `json:"createdTime"`
	Modified string `json:"modifiedTime"`
	Size     string `json:"fileSize"`
	Starred  bool   `json:"starred"`
	Trashed  bool   `json:"trashed"`
	URL      string `json:"viewUrl"`
	Shortcut *struct {
		ID       string `json:"targetFileId"`
		MimeType string `json:"targetMimeType"`
	} `json:"shortcutDetails"`
}

func (f *toolFile) api() driveFile {
	out := driveFile{ID: f.ID, Name: f.Title, MimeType: f.MimeType, Created: f.Created, Modified: f.Modified, Size: f.Size,
		Starred: f.Starred, Trashed: f.Trashed, URL: f.URL}
	if f.Parent != "" {
		out.Parents = []string{f.Parent}
	}
	if f.Owner != "" {
		out.Owners = append(out.Owners, struct {
			Email string `json:"emailAddress"`
		}{f.Owner})
	}
	if s := f.Shortcut; s != nil {
		out.Shortcut = &struct {
			ID       string `json:"targetId"`
			MimeType string `json:"targetMimeType"`
		}{s.ID, s.MimeType}
	}
	return out
}

func filesByTool(ctx kit.Ctx, in FileSearchIn) (raw driveFiles, err error) {
	q, err := in.query(driveTerms{name: "title", inFolder: "parentId = ?"})
	if err != nil {
		return raw, err
	}
	args := map[string]any{"query": q, "excludeContentSnippets": true, "pageSize": kit.Limit(in.Limit, defaultFilePage, maxFilePage)}
	if o := in.order(); o != "" {
		args["orderBy"] = o
	}
	if in.Cursor != "" {
		args["pageToken"] = in.Cursor
	}
	var found struct {
		Files []toolFile `json:"files"`
		Next  string     `json:"nextPageToken"`
	}
	if err := kit.CallTool(ctx, toolSearchFiles, args, &found); err != nil {
		return raw, err
	}
	raw.NextPageToken = found.Next
	for i := range found.Files {
		raw.Files = append(raw.Files, found.Files[i].api())
	}
	return raw, nil
}

func fileByTool(ctx kit.Ctx, id string) (*driveFile, error) {
	var f toolFile
	if err := kit.CallTool(ctx, toolGetFile, map[string]any{"fileId": id, "excludeContentSnippets": true}, &f); err != nil {
		return nil, err
	}
	out := f.api()
	return &out, nil
}

// textByTool reads a text with one call. The tool answers an empty one for a picture and a shortcut alike, so only then the
// file's details are read too.
func textByTool(ctx kit.Ctx, id string) (fileText, error) {
	var got struct {
		Title string `json:"title"`
		Text  string `json:"fileContent"`
	}
	if err := kit.CallTool(ctx, toolReadFile, map[string]any{"fileId": id}, &got); err != nil {
		return fileText{}, err
	}
	t := fileText{name: got.Title, text: plainText(got.Text), from: textConverted}
	if t.text == "" {
		f, err := getFile(ctx, id)
		if err != nil {
			return fileText{}, err
		}
		if f.MimeType == mimeShortcut || f.MimeType == mimeFolder {
			return fileText{}, noText(f.MimeType)
		}
		t.name, t.from = f.Name, textNone
	}
	t.part = utf8.RuneCountInString(t.text) > wholeText
	return t, nil
}
