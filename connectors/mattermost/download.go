package mattermost

import (
	"strconv"

	"viakelso.com/kelso/connectors/kit"
)

// File downloads (docs/design/25-files.md, Per connector).
//
// A Mattermost file id is unique on the server, not per channel: GET /files/{file_id} answers any file the token's
// account may read, whatever channel a rule named. So mattermost.file.download proves membership before the file
// step. Its metadata step is a declared op read of mattermost.file.info with the channel (kit.ReadOp: policy decides
// it as a read of that channel), whose code refuses a file of another channel with file_not_in_target naming
// channel_id; the download op checks the answer once more against its own input. The file step is GET
// /files/{file_id} on the server with the token; Mattermost's size is the stored byte count, so the gateway signs it
// as the exact size and requires the file step to return exactly that many bytes.

// FileTarget names a file of a channel.
type FileTarget struct {
	ChannelRef
	FileID string `json:"file_id" kelso:"summary,target" doc:"The file's 26-character id, as a post's file_ids name it. A file of another channel than channel_id is refused (file_not_in_target)." jsonschema:"pattern=^[a-z0-9]{26}$"`
}

// FileInfoIn reads one file's info.
type FileInfoIn struct {
	FileTarget
}

// FileInfo is a file's info. Name is free text authored by the uploader.
type FileInfo struct {
	ID        string `json:"id"`
	ChannelID string `json:"channel_id"`
	PostID    string `json:"post_id,omitempty"`
	UserID    string `json:"user_id"`
	Name      string `json:"name"`
	Extension string `json:"extension,omitempty"`
	Size      int64  `json:"size"`
	MimeType  string `json:"mime_type,omitempty"`
	// UpdateAt is Mattermost's update_at in milliseconds, the file's version for the download's fingerprint.
	UpdateAt int64  `json:"update_at"`
	Created  string `json:"created_at,omitempty"`
}

// mmFileInfo is Mattermost's FileInfo.
type mmFileInfo struct {
	ID        string `json:"id"`
	UserID    string `json:"user_id"`
	PostID    string `json:"post_id"`
	ChannelID string `json:"channel_id"`
	CreateAt  int64  `json:"create_at"`
	UpdateAt  int64  `json:"update_at"`
	DeleteAt  int64  `json:"delete_at"`
	Name      string `json:"name"`
	Extension string `json:"extension"`
	Size      int64  `json:"size"`
	MimeType  string `json:"mime_type"`
}

// fileTargets: a file's channel, and the file id, a target like a post's id.
var fileTargets = kit.Targets{"channel_id": CanonicalID, "file_id": CanonicalID}

// errFileGone is a file that is deleted, or an answer about another file than the one asked for.
var errFileGone = notFound("no such file")

// errFileNotInChannel is the binding refusal: the file belongs to another channel than channel_id.
func errFileNotInChannel() error { return &kit.ErrNotInTarget{Field: "channel_id"} }

// FileInfoGet reads one file's info and refuses a file of another channel than the one named.
var FileInfoGet = kit.Op[FileInfoIn, FileInfo]{
	ID: "mattermost.file.info", Version: 1, Title: "Get a file's info",
	Summary: "Read the info of file {file_id} in Mattermost channel {channel_id}", Targets: fileTargets,
	Run: func(ctx kit.Ctx, in FileInfoIn) (FileInfo, error) {
		if !ValidID(in.FileID) {
			return FileInfo{}, errBadID
		}
		var f mmFileInfo
		if err := do(ctx, ctx.Request("GET", "/files/{file_id}/info", kit.Path(in.FileID)), &f); err != nil {
			return FileInfo{}, err
		}
		if f.ID != in.FileID || f.DeleteAt != 0 {
			return FileInfo{}, errFileGone
		}
		if f.ChannelID != in.ChannelID {
			return FileInfo{}, errFileNotInChannel()
		}
		if f.Size < 0 || !ValidID(f.UserID) || (f.PostID != "" && !ValidID(f.PostID)) {
			return FileInfo{}, kit.ErrUpstreamBody
		}
		return FileInfo{ID: f.ID, ChannelID: f.ChannelID, PostID: f.PostID, UserID: f.UserID, Name: f.Name,
			Extension: f.Extension, Size: f.Size, MimeType: f.MimeType, UpdateAt: f.UpdateAt, Created: millis(f.CreateAt)}, nil
	},
}

// FileDownloadIn downloads one file of a channel.
type FileDownloadIn struct {
	FileTarget
	kit.DeliverField
}

// meta is the download's metadata from a file's info: the uploader as author, the post as the item, update_at as
// the version, and the size as the exact byte count.
func (f FileInfo) meta() kit.FileMeta {
	m := kit.FileMeta{Name: f.Name, Size: f.Size, Type: kit.NormalizeMediaType(f.MimeType), Author: f.UserID,
		Version: strconv.FormatInt(f.UpdateAt, 10)}
	if f.PostID != "" {
		m.Item = &kit.FileItem{Type: "mattermost.post", ID: f.PostID}
	}
	return m
}

// opFileDownload is FileDownload's id (the post projection names it without an init cycle).
const opFileDownload = "mattermost.file.download"

// postFiles are a post's file references: one per distinct valid file id, in the post's order, each with the post's
// channel, so the download's binding is the channel the post was read in; files counts the distinct ids the post
// names, so a caller can name what it left out.
func postFiles(p mmPost) (out []kit.FileRef, files int) {
	seen := map[string]bool{}
	for _, id := range p.FileIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		if ValidID(id) && ValidID(p.ChannelID) {
			out = append(out, kit.FileRef{Op: opFileDownload, Args: map[string]any{"channel_id": p.ChannelID, "file_id": id}})
		}
	}
	return out, len(seen)
}

// FileDownload downloads a file of a channel's post: metadata (name, size, type, uploader) by default, its content
// inline or through a handle when asked.
var FileDownload = kit.Op[FileDownloadIn, kit.FileResult]{
	ID: opFileDownload, Version: 1, Title: "Download a file",
	Summary: "Download file {file_id} of Mattermost channel {channel_id}", Targets: fileTargets,
	Run: func(ctx kit.Ctx, in FileDownloadIn) (kit.FileResult, error) {
		if !kit.ValidDeliver(in.Deliver) {
			return kit.FileResult{}, invalid("deliver: metadata, inline or handle")
		}
		var f FileInfo
		if err := kit.ReadOp(ctx, FileInfoGet.ID, FileInfoIn{FileTarget: in.FileTarget}, &f); err != nil {
			return kit.FileResult{}, err
		}
		// The read op checks the channel; the download checks its answer again, so a read op answer about another
		// file or channel can never reach the file step.
		if f.ID != in.FileID {
			return kit.FileResult{}, errFileGone
		}
		if f.ChannelID != in.ChannelID {
			return kit.FileResult{}, errFileNotInChannel()
		}
		d, err := kit.Download(ctx, ctx.Request("GET", "/files/{file_id}", kit.Path(in.FileID)), f.meta())
		if err != nil {
			return kit.FileResult{}, err
		}
		return d.Result, nil
	},
}
