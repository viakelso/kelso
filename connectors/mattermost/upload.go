package mattermost

import (
	"strconv"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// File uploads (docs/design/25-files.md, Uploads). mattermost.file.upload posts a staged file in a
// channel, with an optional message, as a new post or a reply. Two requests:
//
//  1. POST /files?channel_id=… with a multipart body whose part files holds the file. The channel travels in the
//     query (Mattermost reads channel_id from the query or the form), so it is in the request hash and the
//     approval's bind. Mattermost stores the file unattached and answers its file info.
//  2. POST /posts with channel_id, message, root_id and file_ids: the file is attached to the new post, which every
//     member of the channel sees.
//
// A file uploaded by step 1 and not attached by step 2 (the post refused, the call cut) stays unattached: no
// channel member sees it, and Mattermost's cleanup removes it. The op is at_most_once: once step 2 left, an answer
// that doesn't refuse it is an unknown outcome, as for mattermost.post.create.

// MaxUploadBytes is Mattermost's default MaxFileSize; a server may set a smaller or larger one and refuses past it.
const MaxUploadBytes = 100 << 20

// FileUploadIn posts a staged file in a channel.
type FileUploadIn struct {
	ChannelRef
	Message string `json:"message,omitempty" kelso:"summary_trim=60,free_text" doc:"A message posted with the file (Markdown). @channel, @all and @here notify every member of the channel." jsonschema:"maxLength=16383"`
	RootID  string `json:"root_id,omitempty" doc:"Reply in this thread: its root post (the post that started the thread), in channel_id. Empty posts a new message." jsonschema:"pattern=^([a-z0-9]{26})?$"`
	kit.FileField
}

// mmUploaded is Mattermost's answer to POST /files.
type mmUploaded struct {
	FileInfos []mmFileInfo `json:"file_infos"`
}

func checkUpload(in FileUploadIn) error {
	if in.RootID != "" && !ValidID(in.RootID) {
		return invalid("root_id is a 26-character post id")
	}
	if len([]rune(in.Message)) > MaxMessageRunes {
		return invalid("the message is longer than Mattermost stores")
	}
	return nil
}

// FileUpload posts a file in a channel as the connection's account.
var FileUpload = kit.Op[FileUploadIn, Post]{
	ID: "mattermost.file.upload", Version: 1, Title: "Post a file",
	Summary: `Post a file in Mattermost channel {channel_id}`, Targets: channelTargets,
	Preview: func(ctx kit.Ctx, in FileUploadIn) (kit.Preview, error) {
		if err := checkUpload(in); err != nil {
			return kit.Preview{}, err
		}
		text := "Post a file in channel " + in.ChannelID
		if in.RootID != "" {
			text = "Post a file in the thread of post " + in.RootID + " in channel " + in.ChannelID
		}
		if st, err := kit.StageOf(ctx); err == nil {
			text += ": " + strconv.Quote(st.Name) + " (" + strconv.FormatInt(st.Size, 10) + " bytes, " + st.Type + ")"
		}
		notes := append(messageNotes(in.Message), "Every member of the channel can download the file.")
		return kit.Preview{Text: text, After: in.Message, RiskNotes: notes}, nil
	},
	Run: func(ctx kit.Ctx, in FileUploadIn) (Post, error) {
		if err := checkUpload(in); err != nil {
			return Post{}, err
		}
		st, err := kit.StageOf(ctx)
		if err != nil {
			return Post{}, err
		}
		if st.Size > MaxUploadBytes {
			return Post{}, &kit.CallError{Code: problem.FileTooLarge, Reason: "Mattermost takes files up to its MaxFileSize (100 MB by default)"}
		}
		prefix, suffix, ctype := kit.Multipart("files", st.Name, st.Type, nil)
		resp, err := kit.Upload(ctx, ctx.Request("POST", "/files", kit.Query("channel_id", in.ChannelID)),
			kit.UploadBody{Prefix: prefix, Suffix: suffix, ContentType: ctype})
		if err != nil {
			return Post{}, err
		}
		var up mmUploaded
		if err := decode(ctx, resp, &up); err != nil {
			return Post{}, err
		}
		if len(up.FileInfos) != 1 || !ValidID(up.FileInfos[0].ID) || up.FileInfos[0].ChannelID != in.ChannelID {
			return Post{}, kit.ErrUpstreamBody
		}
		fid := up.FileInfos[0].ID
		body := map[string]any{"channel_id": in.ChannelID, "message": in.Message, "file_ids": []string{fid}}
		if in.RootID != "" {
			body["root_id"] = in.RootID
		}
		var p mmPost
		if err := sendPost(ctx, body, &p); err != nil {
			return Post{}, err
		}
		if len(p.FileIDs) != 1 || p.FileIDs[0] != fid {
			return Post{}, unknownOutcome
		}
		return created(p, in.ChannelID, in.RootID)
	},
}
