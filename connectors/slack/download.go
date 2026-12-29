package slack

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// File downloads (docs/design/25-files.md, Per connector).
//
// slack.file.info reads a file's metadata with files.info (scope files:read) for one channel: it answers only when
// the file is shared in that channel (its channels, groups or ims, or the conversation ids of its shares), and
// refuses any other with file_not_in_target naming channel, so a rule scoped to a channel holds for the file too.
//
// slack.file.download is the download op. Its metadata step is slack.file.info, a declared read (kit.ReadOp), sent
// in Describe and again in Run; binding is metadata: the file must be shared in the target channel. Its file step
// is the one file: true route, on the file host slack-files (files.slack.com, cred: inject): Slack documents that
// url_private_download needs the token in an Authorization header, and nothing else serves Slack-hosted bytes. A
// file whose url_private_download is not a download path on files.slack.com is refused with file_external before any
// file step and the token never goes there: a remote file (is_external) has another app's URL on any host, and
// Slack says to check the host before attaching a token.
//
// The download path's segments are taken from url_private_download as Slack gives it: files-pri, the file ref
// ("<team>-<file id>", whose file id must be the file asked for), download, and the file name segment, unescaped.
// A name segment that doesn't unescape to one plain path segment is refused as well (file_external), since the
// broker matches only plain segments.

// fileID is a Slack file id.
var fileID = regexp.MustCompile(`^F[A-Z0-9]{6,23}$`)

// fileRef is the file ref segment of a download path: a team (or enterprise) id, a dash and the file id.
var fileRef = regexp.MustCompile(`^[TE][A-Z0-9]{2,23}-F[A-Z0-9]{6,23}$`)

// slackFilesHost is the host of the slack-files file host (the manifest's files.hosts).
const slackFilesHost = "files.slack.com"

// slackFile is a file object as files.info returns it.
type slackFile struct {
	ID                 string                    `json:"id"`
	Name               string                    `json:"name"`
	Title              string                    `json:"title"`
	Mimetype           string                    `json:"mimetype"`
	Size               *int64                    `json:"size"` // absent: unknown
	User               string                    `json:"user"`
	Created            int64                     `json:"created"`
	Updated            int64                     `json:"updated"`
	IsExternal         bool                      `json:"is_external"`
	URLPrivateDownload string                    `json:"url_private_download"`
	Channels           []string                  `json:"channels"`
	Groups             []string                  `json:"groups"`
	IMs                []string                  `json:"ims"`
	Shares             map[string]map[string]any `json:"shares"`
}

// sharedIn reports whether the file is shared in channel.
func (f *slackFile) sharedIn(channel string) bool {
	for _, list := range [][]string{f.Channels, f.Groups, f.IMs} {
		for _, c := range list {
			if c == channel {
				return true
			}
		}
	}
	for _, kind := range []string{"public", "private"} {
		if _, ok := f.Shares[kind][channel]; ok {
			return true
		}
	}
	return false
}

// downloadPath splits a url_private_download into the route's file ref and name. ok is false for anything but
// https://files.slack.com/files-pri/<ref>/download/<name> (no userinfo, port or fragment; a query is dropped, the
// route has none) whose ref names id and whose name segment unescapes to one plain segment.
func downloadPath(raw, id string) (ref, name string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != slackFilesHost || u.User != nil || u.Fragment != "" ||
		u.Opaque != "" {
		return "", "", false
	}
	segs := strings.Split(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	if len(segs) != 4 || segs[0] != "files-pri" || segs[2] != "download" {
		return "", "", false
	}
	ref = segs[1]
	if !fileRef.MatchString(ref) || ref[strings.IndexByte(ref, '-')+1:] != id {
		return "", "", false
	}
	name, err = url.PathUnescape(segs[3])
	if err != nil || !kit.PlainSegment(name) {
		return "", "", false
	}
	return ref, name, true
}

// errExternal: the file is not served by Slack's file host, or its download path can't be sent (downloadPath
// can't tell a name kelso doesn't put in a path from a foreign URL, and Slack states the URL only, so the reason
// names both).
var errExternal = &kit.CallError{Code: problem.FileExternal,
	Reason: "the file is not hosted by Slack (a remote file, or a download URL off files.slack.com), or its name holds a character kelso doesn't put in a download path (';', '\\', a %XX escape); kelso fetches Slack-hosted files only"}

// sizeOf is a file's size in bytes, -1 when Slack's answer doesn't state it: an unknown size is never claimed to be
// an exact 0, which the gateway would compare with the bytes (file_changed).
func sizeOf(s *int64) int64 {
	if s == nil || *s < 0 {
		return -1
	}
	return *s
}

// --- slack.file.info ---

// FileInfoIn names a file and the channel it is read through.
type FileInfoIn struct {
	Channel string `json:"channel" kelso:"summary,target" doc:"Conversation id the file is shared in: C… or G… (channel) or D… (direct message)" jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
	File    string `json:"file" kelso:"summary" doc:"Slack file id (F…), from a message's files" jsonschema:"pattern=^F[A-Z0-9]+$,minLength=7,maxLength=24"`
}

// File is the projection of a file object. Name and title are free text by the uploader (user). DownloadName and
// FileRef are the parts of the Slack-hosted download path; they are empty for an external file.
type File struct {
	ID           string       `json:"id"`
	Channel      string       `json:"channel"`
	Name         string       `json:"name"`
	Title        string       `json:"title,omitempty"`
	Type         string       `json:"type,omitempty"`
	Size         int64        `json:"size"` // -1 when Slack doesn't state it
	User         string       `json:"user,omitempty"`
	Created      string       `json:"created,omitempty"`
	Updated      string       `json:"updated,omitempty"`
	External     bool         `json:"external,omitempty"`
	FileRef      string       `json:"file_ref,omitempty" kelso:"view=full"`
	DownloadName string       `json:"download_name,omitempty" kelso:"view=full"`
	Download     *kit.FileRef `json:"download,omitempty"`
}

// version is the service's version of the file for the fingerprint: its updated time when Slack gives one, else
// its creation time.
func (f *File) version() string {
	if f.Updated != "" {
		return f.Updated
	}
	return f.Created
}

// FileInfo reads a file's metadata through a channel it is shared in.
var FileInfo = kit.Op[FileInfoIn, File]{
	ID: "slack.file.info", Version: 1, Title: "Get a file's details",
	Summary: "Read details of Slack file {file} in channel {channel}",
	Targets: channelTargets,
	Run: func(ctx kit.Ctx, in FileInfoIn) (File, error) {
		if !fileID.MatchString(in.File) {
			return File{}, &kit.CallError{Code: problem.InvalidInput, Reason: "input.file: not a Slack file id"}
		}
		var raw struct {
			envelope
			File slackFile `json:"file"`
		}
		if err := call(ctx, ctx.Request("GET", "/files.info", kit.Query("file", in.File)), &raw); err != nil {
			return File{}, err
		}
		f := raw.File
		if f.ID != in.File {
			return File{}, kit.ErrUpstreamBody
		}
		if !f.sharedIn(in.Channel) {
			return File{}, &kit.ErrNotInTarget{Field: "channel"}
		}
		out := File{ID: f.ID, Channel: in.Channel, Name: f.Name, Title: f.Title, Type: kit.NormalizeMediaType(f.Mimetype),
			Size: sizeOf(f.Size), User: f.User, Created: unixString(f.Created), Updated: unixString(f.Updated),
			External: f.IsExternal}
		if !f.IsExternal {
			if ref, name, ok := downloadPath(f.URLPrivateDownload, f.ID); ok {
				out.FileRef, out.DownloadName = ref, name
				out.Download = &kit.FileRef{Op: "slack.file.download", Args: map[string]any{"channel": in.Channel, "file": f.ID}}
			}
		}
		return out, nil
	},
}

// unixString renders a Unix time in seconds as its decimal string, "" for none.
func unixString(n int64) string {
	if n <= 0 || n > 1<<40 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}

// --- slack.file.download ---

// FileDownloadIn names a file shared in a channel.
type FileDownloadIn struct {
	Channel string `json:"channel" kelso:"summary,target" doc:"Conversation id the file is shared in: C… or G… (channel) or D… (direct message)" jsonschema:"pattern=^[CGD][A-Z0-9]+$,minLength=7,maxLength=24"`
	File    string `json:"file" kelso:"summary" doc:"Slack file id (F…), from a message's files" jsonschema:"pattern=^F[A-Z0-9]+$,minLength=7,maxLength=24"`
	kit.DeliverField
}

// FileDownload downloads a Slack-hosted file shared in a channel.
var FileDownload = kit.Op[FileDownloadIn, kit.FileResult]{
	ID: "slack.file.download", Version: 1, Title: "Download a file",
	Summary: "Download Slack file {file} from channel {channel}",
	Targets: channelTargets,
	Run: func(ctx kit.Ctx, in FileDownloadIn) (kit.FileResult, error) {
		if !kit.ValidDeliver(in.Deliver) {
			return kit.FileResult{}, &kit.CallError{Code: problem.InvalidInput, Reason: "input.deliver: metadata, inline or handle"}
		}
		var f File
		if err := kit.ReadOp(ctx, "slack.file.info", FileInfoIn{Channel: in.Channel, File: in.File}, &f); err != nil {
			return kit.FileResult{}, err
		}
		// slack.file.info refuses a file outside the channel; this holds even if its answer were another's.
		if f.ID != in.File || f.Channel != in.Channel {
			return kit.FileResult{}, &kit.ErrNotInTarget{Field: "channel"}
		}
		if f.External || f.FileRef == "" || f.DownloadName == "" {
			return kit.FileResult{}, errExternal
		}
		meta := kit.FileMeta{Name: fitName(f.Name, f.DownloadName), Size: f.Size, Type: f.Type, Author: fitField(f.User),
			Item: &kit.FileItem{Type: "slack.file", ID: f.ID}, Version: f.version()}
		req := ctx.Request("GET", "/files-pri/{file_ref}/download/{name+}",
			kit.PathParam("file_ref", f.FileRef), kit.PathParam("name", f.DownloadName))
		d, err := kit.Download(ctx, req, meta)
		if err != nil {
			return kit.FileResult{}, err
		}
		return d.Result, nil
	},
}

// fitName fits a service's file name into kit.FileMeta's bounds: invalid UTF-8 and NUL are
// replaced, and a name over kit.MaxFileNameBytes is cut on a rune boundary, keeping a short extension. An empty
// name becomes fallback. A sender or editor chooses the name, so an over-long one must not make the file
// undownloadable (kit.ErrFileMeta is an internal error).
func fitName(s, fallback string) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "�"), "\x00", "�")
	if s == "" {
		return fallback
	}
	if len(s) <= kit.MaxFileNameBytes {
		return s
	}
	ext := ""
	if i := strings.LastIndexByte(s, '.'); i > 0 && len(s)-i <= 16 {
		ext = s[i:]
	}
	stem := s[:kit.MaxFileNameBytes-len(ext)]
	for !utf8.ValidString(stem) {
		stem = stem[:len(stem)-1]
	}
	return stem + ext
}

// fitField is s when it is a valid kit.FileMeta author (UTF-8, no control characters, within
// kit.MaxFileFieldBytes), else "": an author the service can't state within the bounds is left out.
func fitField(s string) string {
	if len(s) > kit.MaxFileFieldBytes || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return ""
	}
	return s
}
