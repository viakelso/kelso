package gitlab_test

import (
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/gitlab"
)

// An item GitLab answers outside the project the path names is withheld and counted (defence in depth): the page
// is not complete, never a whole listing without it.
func TestListsWithholdOtherProjects(t *testing.T) {
	m := loadManifest(t)
	conn := conformance.CannedConn{Config: map[string]string{"host": fakes.HostGitLab}, Credential: fakes.GitLabToken}
	item := func(id, project string) string {
		return `{"id":` + id + `,"iid":` + id + `,"project_id":` + project + `,"title":"t","state":"opened","author":{"username":"a"},"assignees":[],"labels":[]}`
	}
	for _, tc := range []struct{ op, path string }{
		{"gitlab.issue.list", "/projects/42/issues"},
		{"gitlab.mr.list", "/projects/42/merge_requests"},
	} {
		out, err := conformance.InvokeCanned(t, gitlab.Connector(), m, conn, tc.op, `{"project":42}`,
			conformance.Canned{tc.path: `[` + item("1", "42") + `,` + item("2", "43") + `]`})
		if err != nil || out["complete"] != false || out["omitted"] != float64(1) || len(out["items"].([]any)) != 1 {
			t.Errorf("%s: %v %v", tc.op, err, out)
		}
		if r, _ := out["incomplete"].([]any); len(r) != 1 || r[0] != "withheld" {
			t.Errorf("%s: %v", tc.op, out["incomplete"])
		}
	}
	todo := func(id, project string) string {
		return `{"id":` + id + `,"project":{"id":` + project + `},"author":{"username":"a"},"action_name":"assigned","target_type":"Issue","target":{"id":1,"iid":1,"title":"t","state":"opened"},"state":"pending"}`
	}
	out, err := conformance.InvokeCanned(t, gitlab.Connector(), m, conn, "gitlab.todo.list", `{"project":42}`,
		conformance.Canned{"/todos": `[` + todo("1", "42") + `,` + todo("2", "43") + `]`})
	if err != nil || out["complete"] != false || out["omitted"] != float64(1) || len(out["items"].([]any)) != 1 {
		t.Errorf("todos: %v %v", err, out)
	}
}
