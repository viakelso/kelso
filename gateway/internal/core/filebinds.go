package core

import "strings"

// fileBinds says of every download op, the ops whose approval binds what the service said of a file (FileDescriptor.Bind),
// which of its bind fields hold the service's own hash of the file: true is one that only those who may decide the
// approval are shown (09 Sealed values), false names the file. TestFileBinds checks it against the manifests, so a new
// download op or bind field is refused until it is listed here.
var fileBinds = map[string]map[string]bool{
	"atlassian.confluence.attachment.download": {"page": false, "attachment": false},
	"atlassian.jira.attachment.download":       {"attachment": false},
	"github.file.download":                     {"owner": false, "name": false, "sha": true},
	"github.release.asset.download":            {"owner": false, "name": false, "asset": false},
	"gitlab.file.download":                     {"project": false, "sha": true},
	"gitlab.upload.download":                   {"project": false, "secret": false, "filename": false},
	"google.mail.attachment.download":          {"message": false, "part_id": false},
	"linear.upload.download":                   {"org": false, "file": false, "name": false},
	"mail.attachment.download":                 {"id": false, "part": false},
	"mattermost.file.download":                 {"file_id": false},
	"microsoft.mail.attachment.download":       {"message": false, "attachment_id": false},
	"notion.file.download":                     {"space": false, "file": false, "name": false},
	"slack.file.download":                      {"file_ref": false, "name": false},
	"telegram.file.download":                   {"file_path": false},
}

// DeciderBinds returns the fields of an approval's bind that only those who may decide it are shown; nil for none. op is
// the approval's or the statement's, with or without its version.
func DeciderBinds(op string, bind map[string]string) []string {
	id, _, _ := strings.Cut(op, "@")
	var out []string
	for f, hidden := range fileBinds[id] {
		if _, ok := bind[f]; ok && hidden {
			out = append(out, f)
		}
	}
	return out
}
