package slack

import (
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Several files in one message (docs/design/25-files.md, Uploads). slack.files.upload shares staged files
// together in a conversation, as one message with an optional comment: Slack gives each file its own upload URL, so
// each goes in its own upload step (files.getUploadURLExternal, then the bytes), and one files.completeUploadExternal
// shares them all. There is no count limit of kelso's; Slack's own refusal of the share ends the call, and the
// uploaded files, never completed, are never shown.

// FilesUploadIn shares staged files in a conversation.
type FilesUploadIn struct {
	Channel string `json:"channel" kelso:"summary,target" doc:"Conversation id to share the files in: C… or G… (channel, public or private) or D… (direct message)" jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
	Comment string `json:"comment,omitempty" kelso:"summary_trim=60,free_text" doc:"A message posted with the files (Slack mrkdwn; <@U…> mentions a user)" jsonschema:"maxLength=40000"`
	Thread  string `json:"thread_ts,omitempty" kelso:"summary" doc:"Share in the thread of this message (its ts)" jsonschema:"pattern=^[0-9]+[.][0-9]+$,maxLength=24"`
	kit.FilesField
}

// SharedFiles is what a share of several files returns: each file's id and title, and where they were shared.
type SharedFiles struct {
	Files    []SharedFile `json:"files"`
	Channel  string       `json:"channel"`
	ThreadTS string       `json:"thread_ts,omitempty"`
}

// SharedFile is one shared file.
type SharedFile struct {
	FileID string `json:"file_id"`
	Title  string `json:"title,omitempty"`
}

// FilesUpload shares several files in a conversation as one message.
var FilesUpload = kit.Op[FilesUploadIn, SharedFiles]{
	ID: "slack.files.upload", Version: 1, Title: "Share several files",
	Summary: `Share files in Slack channel {channel}`, Targets: channelTargets,
	Preview: func(ctx kit.Ctx, in FilesUploadIn) (kit.Preview, error) {
		p := kit.Preview{After: in.Comment, Text: "Share " + strconv.Itoa(len(in.Files)) + " files in " + where(in.Channel)}
		if in.Thread != "" {
			p.Text += ", in the thread of message " + in.Thread
		}
		if files, err := kit.StagesOf(ctx); err == nil {
			var b strings.Builder
			for _, st := range files {
				b.WriteString("\n" + strconv.Quote(st.Name) + " (" + strconv.FormatInt(st.Size, 10) + " bytes, " + st.Type + ")")
			}
			p.Text += ":" + b.String()
		}
		p.RiskNotes = append([]string{"Every member of the conversation can download the files, and Slack notifies those the comment mentions."},
			textNotes(in.Comment)...)
		return p, nil
	},
	Run: func(ctx kit.Ctx, in FilesUploadIn) (SharedFiles, error) {
		files, err := kit.StagesOf(ctx)
		if err != nil {
			return SharedFiles{}, err
		}
		for _, st := range files {
			switch {
			case st.Size > MaxUploadBytes:
				return SharedFiles{}, &kit.CallError{Code: problem.FileTooLarge, Reason: strconv.Quote(st.Name) + ": Slack takes files up to 1 GB"}
			case st.Size == 0:
				return SharedFiles{}, &kit.CallError{Code: problem.InvalidInput, Reason: strconv.Quote(st.Name) + ": Slack refuses an empty file"}
			}
		}
		share := make([]map[string]string, 0, len(files))
		for _, st := range files {
			var got struct {
				envelope
				UploadURL string `json:"upload_url"`
				FileID    string `json:"file_id"`
			}
			if err := call(ctx, ctx.Request("POST", "/files.getUploadURLExternal", kit.Query("filename", st.Name),
				kit.Query("length", strconv.FormatInt(st.Size, 10))), &got); err != nil {
				return SharedFiles{}, kit.NotDone(err)
			}
			path, ok := uploadURLPath(got.UploadURL)
			if !ok {
				return SharedFiles{}, errUploadURL
			}
			if !fileID.MatchString(got.FileID) {
				return SharedFiles{}, kit.ErrUpstreamBody
			}
			resp, err := kit.Upload(ctx, ctx.Request("POST", "/v1/{ticket}", kit.SignedPath(path)),
				kit.UploadBody{ContentType: st.Type, Files: []kit.UploadFile{{Stage: st.ID}}})
			if err != nil {
				return SharedFiles{}, kit.NotDone(err)
			}
			if resp.Status < 200 || resp.Status > 299 {
				return SharedFiles{}, kit.NotDone(kit.ErrorFor(resp, now(ctx)))
			}
			share = append(share, map[string]string{"id": got.FileID, "title": st.Name})
		}
		body := map[string]any{"files": share, "channel_id": in.Channel}
		if in.Comment != "" {
			body["initial_comment"] = in.Comment
		}
		if in.Thread != "" {
			body["thread_ts"] = in.Thread
		}
		var done struct {
			envelope
			Files []struct {
				ID    string `json:"id"`
				Title string `json:"title"`
			} `json:"files"`
		}
		if err := call(ctx, ctx.Request("POST", "/files.completeUploadExternal", kit.JSON(body)), &done); err != nil {
			return SharedFiles{}, err
		}
		if len(done.Files) != len(share) {
			return SharedFiles{}, unknownShare
		}
		out := SharedFiles{Channel: in.Channel, ThreadTS: in.Thread}
		for i, f := range done.Files {
			if f.ID != share[i]["id"] {
				return SharedFiles{}, unknownShare
			}
			out.Files = append(out.Files, SharedFile{FileID: f.ID, Title: f.Title})
		}
		return out, nil
	},
}
