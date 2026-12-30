package slack

import (
	"net/url"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// File uploads (docs/design/25-files.md, Uploads). slack.file.upload shares a staged file in a
// conversation, with an optional comment, as a new message or a thread reply. Slack's external upload is three
// requests:
//
//  1. files.getUploadURLExternal (filename, length) answers an upload URL on files.slack.com and the file's id;
//  2. the bytes go to that URL (the upload step) on the file host slack-upload (files.slack.com/upload/, cred: none):
//     the URL is a bearer link Slack signed for this file, so no token is sent there, and its path is passed
//     unchanged (kit.SignedPath), never logged or returned;
//  3. files.completeUploadExternal shares the file in the channel, with its title, the comment and the thread.
//
// A file uploaded and never completed (the share refused, the call cut) is never shown anywhere; Slack drops it. So a
// failure to send the bytes is kit.NotDone.

// MaxUploadBytes is the size kelso lets through for Slack (Slack's own limit is 1 GB; the broker ceiling and the
// gateway's stage cap are lower).
const MaxUploadBytes = 1 << 30 // the manifest leaves files.max_upload_bytes at its default (25 MiB), which the gateway checks first

// slackUploadPrefix is the path of Slack's upload URLs on files.slack.com, which the file host slack-upload's
// path_prefix names; the route's path is the rest.
const slackUploadPrefix = "/upload/"

// slackUploadPath is the start of every upload URL's path that kelso sends to (the route /v1/{ticket}: one segment).
const slackUploadPath = "/upload/v1/"

// FileUploadIn shares a staged file in a conversation.
type FileUploadIn struct {
	Channel string `json:"channel" kelso:"summary,target" doc:"Conversation id to share the file in: C… or G… (channel, public or private) or D… (direct message)" jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
	Comment string `json:"comment,omitempty" kelso:"summary_trim=60,free_text" doc:"A message posted with the file (Slack mrkdwn; <@U…> mentions a user)" jsonschema:"maxLength=40000"`
	Title   string `json:"title,omitempty" kelso:"free_text" doc:"The file's title in Slack; the staged file's name by default" jsonschema:"maxLength=255"`
	Thread  string `json:"thread_ts,omitempty" kelso:"summary" doc:"Share in the thread of this message (its ts)" jsonschema:"pattern=^[0-9]+[.][0-9]+$,maxLength=24"`
	kit.FileField
}

// Shared is what an upload returns: the file's id, title and the conversation it was shared in.
type Shared struct {
	FileID   string `json:"file_id"`
	Title    string `json:"title,omitempty"`
	Channel  string `json:"channel"`
	ThreadTS string `json:"thread_ts,omitempty"`
}

// uploadURLPath checks Slack's upload URL and returns its path below slackUploadPrefix, escaped as Slack spelled
// it: https, files.slack.com, no userinfo, port, query or fragment.
func uploadURLPath(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != slackFilesHost || u.User != nil || u.RawQuery != "" ||
		u.Fragment != "" || u.ForceQuery {
		return "", false
	}
	p := u.EscapedPath()
	if rest, ok := strings.CutPrefix(p, slackUploadPath); !ok || rest == "" || strings.Contains(rest, "/") {
		return "", false
	}
	return "/" + strings.TrimPrefix(p, slackUploadPrefix), true
}

// errUploadURL is an upload URL kelso won't send to: off Slack's file host or not an upload path.
var errUploadURL = &kit.CallError{Code: problem.UpstreamError, Reason: "Slack answered an upload URL off files.slack.com/upload/"}

// unknownShare is a share Slack answered without naming the file it was asked for.
var unknownShare = &kit.CallError{Code: problem.UnknownOutcome,
	Reason: "Slack did not confirm the shared file; check the conversation before retrying"}

func previewUpload(ctx kit.Ctx, in FileUploadIn) (kit.Preview, error) {
	p := kit.Preview{After: in.Comment, Text: "Share a file in " + where(in.Channel)}
	if in.Thread != "" {
		p.Text += ", in the thread of message " + in.Thread
	}
	if st, err := kit.StageOf(ctx); err == nil {
		p.Text += ": " + strconv.Quote(st.Name) + " (" + strconv.FormatInt(st.Size, 10) + " bytes, " + st.Type + ")"
	}
	p.RiskNotes = append([]string{"Every member of the conversation can download the file, and Slack notifies those the comment mentions."},
		textNotes(in.Comment)...)
	return p, nil
}

// FileUpload shares a file in a conversation.
var FileUpload = kit.Op[FileUploadIn, Shared]{
	ID: "slack.file.upload", Version: 1, Title: "Share a file",
	Summary: `Share a file in Slack channel {channel}`, Targets: channelTargets,
	Preview: previewUpload,
	Run: func(ctx kit.Ctx, in FileUploadIn) (Shared, error) {
		st, err := kit.StageOf(ctx)
		if err != nil {
			return Shared{}, err
		}
		if st.Size > MaxUploadBytes {
			return Shared{}, &kit.CallError{Code: problem.FileTooLarge, Reason: "Slack takes files up to 1 GB"}
		}
		if st.Size == 0 {
			return Shared{}, &kit.CallError{Code: problem.InvalidInput, Reason: "Slack refuses an empty file"}
		}
		var got struct {
			envelope
			UploadURL string `json:"upload_url"`
			FileID    string `json:"file_id"`
		}
		if err := call(ctx, ctx.Request("POST", "/files.getUploadURLExternal", kit.Query("filename", st.Name),
			kit.Query("length", strconv.FormatInt(st.Size, 10))), &got); err != nil {
			return Shared{}, err
		}
		path, ok := uploadURLPath(got.UploadURL)
		if !ok {
			return Shared{}, errUploadURL
		}
		if !fileID.MatchString(got.FileID) {
			return Shared{}, kit.ErrUpstreamBody
		}
		resp, err := kit.Upload(ctx, ctx.Request("POST", "/v1/{ticket}", kit.SignedPath(path)),
			kit.UploadBody{ContentType: st.Type})
		if err != nil {
			return Shared{}, kit.NotDone(err)
		}
		if resp.Status < 200 || resp.Status > 299 {
			return Shared{}, kit.NotDone(kit.ErrorFor(resp, now(ctx)))
		}
		title := in.Title
		if title == "" {
			title = st.Name
		}
		body := map[string]any{"files": []map[string]string{{"id": got.FileID, "title": title}}, "channel_id": in.Channel}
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
			return Shared{}, err
		}
		if len(done.Files) != 1 || done.Files[0].ID != got.FileID {
			return Shared{}, unknownShare
		}
		return Shared{FileID: got.FileID, Title: done.Files[0].Title, Channel: in.Channel, ThreadTS: in.Thread}, nil
	},
}
