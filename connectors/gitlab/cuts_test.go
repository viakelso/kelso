package gitlab_test

import (
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/gitlab"
)

// A note event gitlab.note.list can't project (a note on a commit, or none) is withheld and counted.
func TestNoteListWithholdsWhatItCantProject(t *testing.T) {
	m := loadManifest(t)
	conn := conformance.CannedConn{Config: map[string]string{"host": fakes.HostGitLab}, Credential: fakes.GitLabToken}
	event := func(id, on string) string {
		return `{"id":` + id + `,"project_id":42,"action_name":"commented on","author":{"username":"a"},` +
			`"note":{"id":` + id + `,"body":"b","author":{"username":"a"},"noteable_type":"` + on + `","noteable_iid":1}}` //nolint:misspell // GitLab's field name
	}
	out, err := conformance.InvokeCanned(t, gitlab.Connector(), m, conn, "gitlab.note.list", `{"project":42}`,
		conformance.Canned{"/projects/42/events": `[` + event("1", "Issue") + `,` + event("2", "Commit") + `]`})
	if err != nil || out["complete"] != false || out["omitted"] != float64(1) || len(out["items"].([]any)) != 1 {
		t.Errorf("notes: %v %v", err, out)
	}
}
