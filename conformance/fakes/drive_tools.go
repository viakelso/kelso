package fakes

import (
	_ "embed"
	"encoding/json"
	"strconv"
	"strings"
)

// The Drive fake's MCP side: the reading tools of Google's Drive MCP server over the same files, by the definitions the real
// one lists (without their descriptions). A page is made of the files the search looked through, so it can be short or empty and
// still have a next one.

//go:embed drive_tools.json
var driveToolDefs []byte

// ListTools returns the tools' definitions.
func (d *Drive) ListTools(string) []json.RawMessage { return toolDefs(driveToolDefs) }

// CallTool answers a call of a tool.
func (d *Drive) CallTool(_, tool string, args json.RawMessage) json.RawMessage {
	var in struct {
		FileID, Query, PageToken, OrderBy string
		PageSize                          *int
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return toolError(err.Error())
	}
	if tool == "search_files" {
		size := 10
		if in.PageSize != nil {
			size = *in.PageSize
		}
		match, err := driveQuery(in.Query, true)
		off, bad := strconv.Atoi("0" + in.PageToken)
		switch {
		case err != nil || bad != nil:
			return toolError("Invalid query, error at index: 0")
		case size < 1:
			return toolError("Page size must be positive.")
		}
		out, found, end := map[string]any{}, []map[string]any{}, min(off+size, len(d.files))
		for _, f := range d.files[min(off, end):end] {
			if match(f) {
				found = append(found, f.toolWire())
			}
		}
		if len(found) > 0 {
			out["files"] = found
		}
		if end < len(d.files) {
			out["nextPageToken"] = strconv.Itoa(end)
		}
		return toolResult(out)
	}
	f := d.find(in.FileID)
	switch {
	case f == nil:
		return toolError("Item not found: " + in.FileID + ". Please check the ID and try again.")
	case tool == "get_file_metadata":
		return toolResult(f.toolWire())
	case tool == "read_file_content" && f.mime == googleApps+"folder":
		return toolError("Reading a folder is not supported.")
	case tool == "read_file_content":
		out := map[string]any{"title": f.name, "viewUrl": f.link()}
		if f.target == "" {
			out["fileContent"] = f.converted
		}
		return toolResult(out)
	}
	return toolError("Unknown tool " + tool)
}

func (f *driveFile) toolWire() map[string]any {
	at := f.modified.UTC().Format("2006-01-02T15:04:05.000Z")
	out := map[string]any{"id": f.id, "title": f.name, "mimeType": f.mime, "parentId": f.parent, "owner": f.owner, "createdTime": at,
		"modifiedTime": at, "viewUrl": f.link(), "starred": f.starred, "trashed": f.trashed}
	if !strings.HasPrefix(f.mime, googleApps) {
		out["fileSize"] = strconv.Itoa(len(f.media))
	}
	if f.target != "" {
		out["shortcutDetails"] = map[string]string{"targetFileId": f.target, "targetMimeType": f.targetMime}
	}
	return out
}
