package atlassian_test

import (
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/conformance"
)

func reasons(out map[string]any) string {
	r, _ := out["incomplete"].([]any)
	parts := make([]string, len(r))
	for i, x := range r {
		parts[i] = `"` + x.(string) + `"`
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// An issue Jira's search answers outside the asked project, and a Confluence space without a usable id, are withheld
// and counted: the page is not complete, never a whole listing without them.
func TestPagesWithholdWhatTheyDrop(t *testing.T) {
	m := loadManifest(t)
	cfg := conformance.CannedConn{Config: map[string]string{"host": fakes.HostAtlassianCloud}, Credential: fakes.JiraCloudCredential, Variant: "cloud_token"}
	issue := func(id, project string) string {
		return `{"id":"` + id + `","key":"K-` + id + `","fields":{"summary":"s","project":{"id":"` + project + `"},"status":{"name":"S"},"labels":[]}}`
	}
	out, err := conformance.InvokeCanned(t, atlassian.Connector(), m, cfg, "atlassian.jira.issue.search", `{"project":"100"}`,
		conformance.Canned{"/search/jql": `{"isLast":true,"issues":[` + issue("1", "100") + `,` + issue("2", "200") + `]}`})
	if err != nil || out["complete"] != false || reasons(out) != `["withheld"]` || out["omitted"] != float64(1) || len(out["items"].([]any)) != 1 {
		t.Errorf("jira search: %v %v", err, out)
	}
	out, err = conformance.InvokeCanned(t, atlassian.Connector(), m, cfg, "atlassian.confluence.space.list", `{}`,
		conformance.Canned{"/spaces": `{"results":[{"id":"123","key":"K","name":"n"},{"id":"no id","key":"X","name":"x"}],"_links":{}}`})
	if err != nil || out["complete"] != false || reasons(out) != `["withheld"]` || out["omitted"] != float64(1) || len(out["items"].([]any)) != 1 {
		t.Errorf("confluence spaces: %v %v", err, out)
	}
}

// Objects name what they left out: an issue with a subtask without a Jira id cuts subtasks, an attachment list
// with an attachment without one cuts items, and a Confluence upload answer with an attachment kelso can't
// project cuts attachments.
func TestObjectsNameTheirCuts(t *testing.T) {
	m := loadManifest(t)
	cfg := conformance.CannedConn{Config: map[string]string{"host": fakes.HostAtlassianCloud}, Credential: fakes.JiraCloudCredential, Variant: "cloud_token"}
	cut := func(out map[string]any, field string) any {
		c, _ := out["truncated"].(map[string]any)
		return c[field]
	}
	issue := `{"id":"1","key":"K-1","fields":{"summary":"s","project":{"id":"100"},"status":{"name":"S"},"labels":[],` +
		`"subtasks":[{"id":"2","key":"K-2","fields":{"summary":"a","status":{"name":"S"}}},{"id":"x","key":"K-3","fields":{"summary":"b","status":{"name":"S"}}}],` +
		`"attachment":[{"id":"10","filename":"a.txt","mimeType":"text/plain"},{"id":"bad","filename":"b.txt"}]}}`
	out, err := conformance.InvokeCanned(t, atlassian.Connector(), m, cfg, "atlassian.jira.issue.get", `{"project":"100","issue":"1"}`,
		conformance.Canned{"/issue/1": issue})
	if err != nil || cut(out, "subtasks") != float64(2) || len(out["subtasks"].([]any)) != 1 {
		t.Errorf("subtasks: %v %v", err, out)
	}
	out, err = conformance.InvokeCanned(t, atlassian.Connector(), m, cfg, "atlassian.jira.attachment.list", `{"project":"100","issue":"1"}`,
		conformance.Canned{"/issue/1": issue})
	if err != nil || cut(out, "items") != float64(2) || len(out["items"].([]any)) != 1 {
		t.Errorf("attachments: %v %v", err, out)
	}
	// An allowed value Jira answers without an id is one no edit could name: the field says it cut it.
	edit := `{"id":"1","key":"K-1","fields":{"summary":"s","project":{"id":"100"},"priority":{"id":"3","name":"Medium"}},` +
		`"editmeta":{"fields":{"priority":{"name":"Priority","schema":{"type":"priority"},"operations":["set"],` +
		`"allowedValues":[{"id":"3","name":"Medium"},{"name":"No id"}]}}}}`
	out, err = conformance.InvokeCanned(t, atlassian.Connector(), m, cfg, "atlassian.jira.issue.field.list", `{"project":"100","issue":"1"}`,
		conformance.Canned{"/issue/1": edit})
	fields, _ := out["fields"].([]any)
	if err != nil || len(fields) != 1 || cut(fields[0].(map[string]any), "allowed") != float64(2) || len(fields[0].(map[string]any)["allowed"].([]any)) != 1 {
		t.Errorf("allowed values: %v %v", err, out)
	}
	space, page := "98305", "1002"
	out, err = conformance.InvokeCanned(t, atlassian.Connector(), m, cfg, "atlassian.confluence.attachment.upload",
		`{"space":"`+space+`","page":"`+page+`","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`, conformance.Canned{
			"/pages/" + page:                         `{"id":"` + page + `","spaceId":"` + space + `","status":"current","title":"t","version":{"number":1}}`,
			"/content/" + page + "/child/attachment": `{"results":[{"id":"att11","title":"report.txt","extensions":{"mediaType":"text/plain","fileSize":26},"version":{"number":1}},{"title":"no id"}]}`})
	if err != nil || cut(out, "attachments") != float64(2) || len(out["attachments"].([]any)) != 1 {
		t.Errorf("upload: %v %v", err, out)
	}
}
