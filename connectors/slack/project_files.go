package slack

import "viakelso.com/kelso/connectors/kit"

// File references in message projections (docs/design/25-files.md). A message's files are
// projected as their id, their name (free text by the message's author) and, for a Slack-hosted file, a reference to
// slack.file.download in the message's channel. No file URL (url_private, permalink, thumbnails) reaches the
// caller: a file's bytes are fetched only through the download op, under policy.

// slackMessageFile is a file as a message carries it.
type slackMessageFile struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Mode       string `json:"mode"` // "tombstone" for a deleted file, "hidden_by_limit" past the plan's history
	IsExternal bool   `json:"is_external"`
}

// MessageFile is a file of a message.
type MessageFile struct {
	ID       string       `json:"id"`
	Name     string       `json:"name,omitempty"`
	Download *kit.FileRef `json:"download,omitempty"`
}

// projectFiles projects a message's files in channel: deleted files are left out, and only files with a Slack file
// id are kept (an id is what the download op takes). A file hidden past the plan's history or without an id is a cut
// in "files", counting every file but the deleted.
func projectFiles(channel string, files []slackMessageFile, cut *kit.Truncated) []MessageFile {
	var out []MessageFile
	var cuts, deleted int
	for _, f := range files {
		switch {
		case f.Mode == "tombstone":
			deleted++
			continue
		case !fileID.MatchString(f.ID) || f.Mode == "hidden_by_limit":
			cuts++
			continue
		}
		mf := MessageFile{ID: f.ID, Name: f.Name}
		if !f.IsExternal {
			mf.Download = &kit.FileRef{Op: "slack.file.download", Args: map[string]any{"channel": channel, "file": f.ID}}
		}
		out = append(out, mf)
	}
	if cuts > 0 {
		cut.Cut("files", len(files)-deleted)
	}
	return out
}
