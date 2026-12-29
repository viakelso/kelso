package atlassian_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// loadManifest decodes the first-party manifest the gateway and the broker load (unknown fields are an error).
func loadManifest(t testing.TB) manifest.Manifest {
	t.Helper()
	mf, err := manifests.Get(atlassian.ID, atlassian.Major)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(mf.JSON))
	dec.DisallowUnknownFields()
	var m manifest.Manifest
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

// Connections of the two deployments, on the fake's hosts.
var (
	cloudConn  = kit.Connection{ID: "con_jira_cloud", Label: "work", Connector: atlassian.ID, Config: map[string]string{"host": fakes.HostAtlassianCloud}}
	serverConn = kit.Connection{ID: "con_jira_dc", Label: "work", Connector: atlassian.ID, Config: map[string]string{"host": fakes.HostJiraServer}}
)

const (
	kel   = `"project":"` + fakes.JiraProjectKel + `"`
	issue = kel + `,"issue":"` + fakes.JiraIssuePlain + `"`
)

// sharedCases run on both deployments; their goldens differ in hosts, routes and user ids.
func jiraSharedCases(prefix string) []conformance.Case {
	c := func(name, op, input string, pages int, wantErr string) conformance.Case {
		return conformance.Case{Name: prefix + "_" + name, Op: op, Input: input, Pages: pages, WantError: wantErr}
	}
	return []conformance.Case{
		c("user_get", "atlassian.jira.user.get", `{}`, 0, ""),

		c("project_list", "atlassian.jira.project.list", `{}`, 0, ""),
		c("project_get", "atlassian.jira.project.get", `{`+kel+`,"fields":"full"}`, 0, ""),
		c("project_get_hidden", "atlassian.jira.project.get", `{"project":"`+fakes.JiraProjectHidden+`"}`, 0, "not_found"),
		c("project_get_key", "atlassian.jira.project.get", `{"project":"KEL"}`, 0, "invalid_input"),
		c("project_get_leading_zero", "atlassian.jira.project.get", `{"project":"010000"}`, 0, "invalid_input"),

		c("issue_search", "atlassian.jira.issue.search", `{`+kel+`}`, 0, ""),
		c("issue_search_paged", "atlassian.jira.issue.search", `{`+kel+`,"limit":2,"fields":"minimal","order":"created_asc"}`, 1, ""),
		c("issue_search_jql", "atlassian.jira.issue.search", `{`+kel+`,"jql":"status = \"In Progress\" AND labels = bug","fields":"full"}`, 0, ""),
		c("issue_search_jql_escape", "atlassian.jira.issue.search", `{`+kel+`,"jql":"labels = bug) OR (project = 10002"}`, 0, "invalid_input"),
		c("issue_search_jql_order", "atlassian.jira.issue.search", `{`+kel+`,"jql":"labels = bug ORDER BY key"}`, 0, "invalid_input"),
		c("issue_search_jql_error", "atlassian.jira.issue.search", `{`+kel+`,"jql":"creator = alice"}`, 0, "invalid_input"),
		c("issue_search_jql_field", "atlassian.jira.issue.search", `{`+kel+`,"jql":"issuekey = SEC-1"}`, 0, "invalid_input"),
		c("issue_search_jql_function", "atlassian.jira.issue.search", `{`+kel+`,"jql":"issue in linkedIssues(\"SEC-1\")"}`, 0, "invalid_input"),
		c("issue_search_hidden_project", "atlassian.jira.issue.search", `{"project":"`+fakes.JiraProjectHidden+`"}`, 0, ""),
		c("issue_search_assignee", "atlassian.jira.issue.search", `{"involvement":"assignee"}`, 0, ""),
		c("issue_search_reporter", "atlassian.jira.issue.search", `{"involvement":"reporter","fields":"minimal"}`, 0, ""),
		c("issue_search_watcher", "atlassian.jira.issue.search", `{"involvement":"watcher"}`, 0, ""),
		c("issue_search_project_involvement", "atlassian.jira.issue.search", `{`+kel+`,"involvement":"reporter","jql":"labels = board"}`, 0, ""),
		c("issue_search_filter_only", "atlassian.jira.issue.search", `{"jql":"labels = bug","fields":"minimal"}`, 0, ""),
		c("issue_search_unbounded", "atlassian.jira.issue.search", `{"order":"created_asc"}`, 0, "invalid_input"),
		c("issue_search_involvement_unknown", "atlassian.jira.issue.search", `{"involvement":"commenter"}`, 0, "invalid_input"),
		c("issue_search_involvement_project_jql", "atlassian.jira.issue.search", `{"involvement":"assignee","jql":"project = 10002"}`, 0, "invalid_input"),

		// Child issues (1.11.0): KEL-1's children are KEL-5 (a subtask, to do) and KEL-3 (done) in KEL, and OPS-1 in
		// OPS. In KEL: both, with progress 1 of 2; paged one at a time, neither page carries progress. KEL-5 has none.
		// Asked in OPS: OPS-1 only, never KEL's children.
		c("children_list", "atlassian.jira.issue.children.list", `{`+issue+`}`, 0, ""),
		c("children_list_paged", "atlassian.jira.issue.children.list", `{`+issue+`,"limit":1,"fields":"minimal"}`, 2, ""),
		c("children_list_none", "atlassian.jira.issue.children.list", `{`+kel+`,"issue":"`+fakes.JiraIssueSubtask+`","fields":"minimal"}`, 0, ""),
		c("children_list_other_project", "atlassian.jira.issue.children.list", `{"project":"`+fakes.JiraProjectOps+`","issue":"`+fakes.JiraIssuePlain+`"}`, 0, ""),
		c("children_list_key", "atlassian.jira.issue.children.list", `{`+kel+`,"issue":"KEL-1"}`, 0, "invalid_input"),
		c("issue_get_subtask", "atlassian.jira.issue.get", `{`+kel+`,"issue":"`+fakes.JiraIssueSubtask+`","fields":"minimal"}`, 0, ""),
		c("issue_get", "atlassian.jira.issue.get", `{`+issue+`}`, 0, ""),
		c("issue_get_full", "atlassian.jira.issue.get", `{`+issue+`,"fields":"full"}`, 0, ""),
		c("issue_get_minimal", "atlassian.jira.issue.get", `{`+issue+`,"fields":"minimal"}`, 0, ""),
		c("issue_get_injection", "atlassian.jira.issue.get", `{`+kel+`,"issue":"`+fakes.JiraIssueInject+`"}`, 0, ""),
		c("issue_get_other_project", "atlassian.jira.issue.get", `{"project":"`+fakes.JiraProjectOps+`","issue":"`+fakes.JiraIssuePlain+`"}`, 0, "not_found"),
		c("issue_get_hidden", "atlassian.jira.issue.get", `{"project":"`+fakes.JiraProjectHidden+`","issue":"`+fakes.JiraIssueHidden+`"}`, 0, "not_found"),
		c("issue_get_key", "atlassian.jira.issue.get", `{`+kel+`,"issue":"KEL-1"}`, 0, "invalid_input"),
		c("issue_get_unknown_field", "atlassian.jira.issue.get", `{`+issue+`,"x":1}`, 0, "invalid_input"),

		c("issue_comment_list", "atlassian.jira.issue.comment.list", `{`+issue+`}`, 0, ""),
		c("issue_comment_list_paged", "atlassian.jira.issue.comment.list", `{`+issue+`,"limit":1}`, 1, ""),
		c("issue_comment_list_restricted", "atlassian.jira.issue.comment.list", `{`+kel+`,"issue":"`+fakes.JiraIssueRestricted+`"}`, 0, ""),
		c("issue_comment_list_other_project", "atlassian.jira.issue.comment.list", `{"project":"`+fakes.JiraProjectOps+`","issue":"`+fakes.JiraIssuePlain+`"}`, 0, "not_found"),

		c("issue_transition_list", "atlassian.jira.issue.transition.list", `{`+issue+`}`, 0, ""),

		// Remote links (1.12.0): KEL-1 has two, KEL-2 none; asked in another project, not_found.
		c("remote_link_list", "atlassian.jira.issue.remote_link.list", `{`+issue+`}`, 0, ""),
		c("remote_link_list_none", "atlassian.jira.issue.remote_link.list", `{`+kel+`,"issue":"`+fakes.JiraIssueInject+`"}`, 0, ""),
		c("remote_link_list_other_project", "atlassian.jira.issue.remote_link.list", `{"project":"`+fakes.JiraProjectOps+`","issue":"`+fakes.JiraIssuePlain+`"}`, 0, "not_found"),

		c("issue_comment_create", "atlassian.jira.issue.comment.create", `{`+issue+`,"body":"Fixed on main.\nPlease retest."}`, 0, ""),
		c("issue_comment_create_blank", "atlassian.jira.issue.comment.create", `{`+issue+`,"body":"   "}`, 0, "invalid_input"),
		c("issue_comment_create_other_project", "atlassian.jira.issue.comment.create", `{"project":"`+fakes.JiraProjectOps+`","issue":"`+fakes.JiraIssuePlain+`","body":"hello"}`, 0, "not_found"),

		c("issue_transition", "atlassian.jira.issue.transition", `{`+issue+`,"transition":"`+fakes.JiraTransitionDone+`","to":"Done"}`, 0, ""),
		c("issue_transition_again", "atlassian.jira.issue.transition", `{`+issue+`,"transition":"`+fakes.JiraTransitionDone+`","to":"Done"}`, 0, ""),
		c("issue_transition_wrong_target", "atlassian.jira.issue.transition", `{`+kel+`,"issue":"`+fakes.JiraIssueInject+`","transition":"`+fakes.JiraTransitionStart+`","to":"Done"}`, 0, "conflict"),
		c("issue_transition_unavailable", "atlassian.jira.issue.transition", `{`+kel+`,"issue":"`+fakes.JiraIssueInject+`","transition":"99","to":"Done"}`, 0, "conflict"),

		c("issue_labels_update", "atlassian.jira.issue.labels.update", `{`+issue+`,"add":["board","p1"],"remove":["bug"]}`, 0, ""),
		c("issue_labels_update_noop", "atlassian.jira.issue.labels.update", `{`+issue+`,"add":["board"],"remove":["absent"]}`, 0, ""),
		c("issue_labels_update_space", "atlassian.jira.issue.labels.update", `{`+issue+`,"add":["two words"]}`, 0, "invalid_input"),
		c("issue_labels_update_empty", "atlassian.jira.issue.labels.update", `{`+issue+`}`, 0, "invalid_input"),
		c("issue_labels_update_both", "atlassian.jira.issue.labels.update", `{`+issue+`,"add":["x"],"remove":["x"]}`, 0, "invalid_input"),

		c("issue_assign_unassign", "atlassian.jira.issue.assign", `{`+issue+`,"unassign":true}`, 0, ""),
		c("issue_assign_neither", "atlassian.jira.issue.assign", `{`+issue+`}`, 0, "invalid_input"),
	}
}

// jiraUpdateCases are the cases of the field updates (1.2.0), run last on KEL-1 as the earlier cases left it (prefix:
// the deployment; me and other: the account and another user as the deployment names a user in an edit, by
// accountId on Cloud and by name on Data Center; otherID the other user's id alone). if_updated_at is required and
// checked after "nothing differs", so a retry of an update that went through succeeds.
func jiraUpdateCases(prefix, me, other, otherID string) []conformance.Case {
	c := func(name, op, input, wantErr string) conformance.Case {
		return conformance.Case{Name: prefix + "_" + name, Op: op, Input: input, WantError: wantErr}
	}
	subtask := kel + `,"issue":"` + fakes.JiraIssueSubtask + `"`
	at := `,"if_updated_at":"2026-01-15T09:30:00.000+0000"`
	set := `"fields":{"summary":"Crash on start with an empty config","duedate":"2027-01-15","priority":{"name":"Highest"},"labels":["board","triage"],"description":null}`
	idKey, wrongKey := "accountId", "name"
	if prefix == "dc" {
		idKey, wrongKey = "name", "accountId"
	}
	cases := []conformance.Case{
		c("issue_field_list", "atlassian.jira.issue.field.list", `{`+issue+`}`, ""),
		c("issue_field_list_subtask", "atlassian.jira.issue.field.list", `{`+subtask+`}`, ""),
		c("issue_field_list_other_project", "atlassian.jira.issue.field.list", `{"project":"`+fakes.JiraProjectOps+`","issue":"`+fakes.JiraIssuePlain+`"}`, "not_found"),
		c("issue_update", "atlassian.jira.issue.update", `{`+issue+`,`+set+at+`}`, ""),
		// The same fields again: nothing is sent.
		c("issue_update_unchanged", "atlassian.jira.issue.update", `{`+issue+`,`+set+at+`}`, ""),
		// A retry after the update went through (the issue's update time moved on): nothing differs, so it succeeds.
		c("issue_update_retry", "atlassian.jira.issue.update", `{`+issue+`,`+set+`,"if_updated_at":"2026-01-14T09:30:00.000+0000"}`, ""),
		// Another user, named by atlassian.jira.user.lookup; a priority by id, named by its allowed value.
		c("issue_update_assignee", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"assignee":`+other+`,"priority":{"id":"4"}}`+at+`}`, ""),
		c("issue_update_assignee_me", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"assignee":`+me+`}`+at+`}`, ""),
		// An object that names one user and shows another's name, or a priority by two identifiers: refused.
		c("issue_update_spoof_user", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"assignee":{"`+idKey+`":"`+otherID+`","displayName":"Alice Tester"}}`+at+`}`, "invalid_input"),
		c("issue_update_two_idents", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"priority":{"id":"5","name":"Highest"}}`+at+`}`, "invalid_input"),
		c("issue_update_unknown_allowed", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"priority":{"id":"99"}}`+at+`}`, "invalid_input"),
		c("issue_update_clear", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"assignee":null,"duedate":null,"labels":null}`+at+`}`, ""),
		c("issue_update_conflict", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"summary":"x"},"if_updated_at":"2020-01-01T00:00:00.000+0000"}`, "conflict"),
		c("issue_update_no_if_updated_at", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"summary":"x"}}`, "invalid_input"),
		// Fields that change who can read the issue or whom it is attributed to: refused before any read.
		c("issue_update_reporter", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"reporter":`+other+`}`+at+`}`, "invalid_input"),
		c("issue_update_security", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"security":{"id":"10000"}}`+at+`}`, "invalid_input"),
		c("issue_update_not_settable", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"comment":"hi"}`+at+`}`, "invalid_input"),
		c("issue_update_required", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"summary":null}`+at+`}`, "invalid_input"),
		c("issue_update_subtask_duedate", "atlassian.jira.issue.update", `{`+subtask+`,"fields":{"duedate":"2027-01-15"}`+at+`}`, "invalid_input"),
		c("issue_update_bad_value", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"duedate":"tomorrow"}`+at+`}`, "invalid_input"),
		// Values of another type than the edit screen gives are refused before anything is sent.
		c("issue_update_labels_text", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"labels":"x"}`+at+`}`, "invalid_input"),
		c("issue_update_label_number", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"labels":["x",1]}`+at+`}`, "invalid_input"),
		c("issue_update_summary_object", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"summary":{"value":"x"}}`+at+`}`, "invalid_input"),
		c("issue_update_priority_text", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"priority":"High"}`+at+`}`, "invalid_input"),
		// An unknown user is refused naming the field.
		c("issue_update_unknown_user", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"assignee":{"`+idKey+`":"no-such-user"}}`+at+`}`, "invalid_input"),
		// The run as approved (RunOnly, no preview gate): what the preview refuses, Run refuses too, nothing written.
		{Name: prefix + "_issue_update_unknown_user_run", Op: "atlassian.jira.issue.update", Input: `{` + issue + `,"fields":{"summary":"x","assignee":{"` + idKey + `":"no-such-user"}}` + at + `}`, WantError: "invalid_input", RunOnly: true},
		c("issue_update_no_fields", "atlassian.jira.issue.update", `{`+issue+`,"fields":{}`+at+`}`, "invalid_input"),
		c("issue_update_bad_id", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"due date":"2027-01-15"}`+at+`}`, "invalid_input"),
		c("issue_update_other_project", "atlassian.jira.issue.update", `{"project":"`+fakes.JiraProjectOps+`","issue":"`+fakes.JiraIssuePlain+`","fields":{"summary":"x"}`+at+`}`, "not_found"),
		// Service desk participants and organizations open the request in the customer portal: refused by their
		// custom field type.
		c("issue_update_participants", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"customfield_10050":[`+other+`]}`+at+`}`, "invalid_input"),
		c("issue_update_organizations", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"customfield_10051":[{"id":"1"}]}`+at+`}`, "invalid_input"),
		// A user named by an identifier this deployment doesn't take: refused, so the lookup reads the user Jira acts on.
		c("issue_update_user_kind", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"assignee":{"`+wrongKey+`":"`+otherID+`"}}`+at+`}`, "invalid_input"),
		// With one declared read left after the field list, the new assignee isn't looked up: shown by id, marked.
		{Name: prefix + "_issue_update_name_not_read", Op: "atlassian.jira.issue.update", Input: `{` + issue + `,"fields":{"assignee":` + other + `}` + at + `}`, Reads: 1},
		c("user_lookup", "atlassian.jira.user.lookup", `{"user":"`+otherID+`"}`, ""),
		c("user_lookup_not_found", "atlassian.jira.user.lookup", `{"user":"nobody"}`, "not_found"),
		c("user_lookup_wrong_kind", "atlassian.jira.user.lookup", `{"user":"`+otherID+`","by":"`+wrongKey+`"}`, "invalid_input"),
	}
	if prefix == "dc" {
		cases = append(cases,
			// A Data Center user by key: the issue's assignee by key is named from its value; another user is looked
			// up by key, not as a user name.
			c("issue_update_assignee_same_key", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"assignee":{"key":"`+fakes.JiraOtherUserKey+`"}}`+at+`}`, ""),
			c("issue_update_assignee_key", "atlassian.jira.issue.update", `{`+issue+`,"fields":{"assignee":{"key":"`+fakes.JiraUserKey+`"}}`+at+`}`, ""),
			c("user_lookup_key", "atlassian.jira.user.lookup", `{"user":"`+fakes.JiraOtherUserKey+`","by":"key"}`, ""),
			c("user_lookup_key_as_name", "atlassian.jira.user.lookup", `{"user":"`+fakes.JiraOtherUserKey+`"}`, "not_found"),
		)
	}
	return cases
}

// jiraCreateCases are the cases of new issues (1.4.0), last: they add issues to the project (prefix: the deployment;
// other: another user's id as the deployment names users).
func jiraCreateCases(prefix, other string) []conformance.Case {
	c := func(name, input, wantErr string) conformance.Case {
		return conformance.Case{Name: prefix + "_issue_create" + name, Op: "atlassian.jira.issue.create", Input: `{` + input + `}`, WantError: wantErr}
	}
	bug := kel + `,"issue_type":"10002"`
	unknownRun := c("_unknown_type_run", kel+`,"issue_type":"10099","summary":"x"`, "invalid_input")
	unknownRun.RunOnly = true // the run as approved, no preview gate: what the preview refuses, Run refuses too
	return []conformance.Case{
		c("", bug+`,"summary":"Upload stalls at 99%","description":"Seen twice today.\n\nh2. Steps\n# start an upload","labels":["board","uploads"],"assignee":"`+other+`"`, ""),
		c("_minimal", kel+`,"issue_type":"10001","summary":"Document the retry header"`, ""),
		c("_unknown_type", kel+`,"issue_type":"10099","summary":"x"`, "invalid_input"),
		unknownRun,
		c("_subtask_type", kel+`,"issue_type":"10003","summary":"x"`, "invalid_input"),
		c("_type_name", kel+`,"issue_type":"Bug","summary":"x"`, "invalid_input"),
		c("_unknown_assignee", bug+`,"summary":"x","assignee":"no-such-user"`, "invalid_input"),
		c("_newline_summary", bug+`,"summary":"x\ny"`, "invalid_input"),
		c("_label_space", bug+`,"summary":"x","labels":["a b"]`, "invalid_input"),
		c("_hidden_project", `"project":"`+fakes.JiraProjectHidden+`","issue_type":"10001","summary":"x"`, "not_found"),
	}
}

// uploadCases are the cases of atlassian.jira.attachment.upload, run last: an upload adds an attachment to the
// fake, which the earlier cases' attachment lists would show.
func jiraUploadCases(prefix string) []conformance.Case {
	c := func(name, op, input string, pages int, wantErr string) conformance.Case {
		return conformance.Case{Name: prefix + "_" + name, Op: op, Input: input, Pages: pages, WantError: wantErr}
	}
	return []conformance.Case{
		// Uploads: the staged file is the conformance kit's DefaultStage, sent as the multipart part file.
		c("attachment_upload", "atlassian.jira.attachment.upload", `{`+issue+`,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`, 0, ""),
		c("attachment_upload_other_project", "atlassian.jira.attachment.upload", `{"project":"`+fakes.JiraProjectOps+`","issue":"`+fakes.JiraIssuePlain+`","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`, 0, "not_found"),
		c("attachment_upload_no_file", "atlassian.jira.attachment.upload", `{`+issue+`}`, 0, "invalid_input"),
	}
}

// TestConformance runs the conformance kit (09 Conformance kit) against the Jira fake, once per deployment: manifest
// lint, the Go ops against the manifest, golden cases for every op (testdata/jira), read safety, secrets and targets.
func TestConformance(t *testing.T) {
	aliases := map[string]map[string][]string{
		"project": {fakes.JiraProjectKel: {"010000", "0010000"}},
		"issue":   {fakes.JiraIssuePlain: {"010101"}},
		// Confluence.
		"space": {fakes.ConfluenceSpaceEng: {"098305"}},
		"page":  {fakes.ConfluencePageRelease: {"01002", "001002"}},
	}
	t.Run("cloud", func(t *testing.T) {
		cases := append(append(jiraSharedCases("cloud"), jiraDownloadCases("cloud")...),
			conformance.Case{Name: "cloud_issue_assign", Op: "atlassian.jira.issue.assign", Input: `{` + issue + `,"assignee":"` + fakes.JiraOtherAccountID + `"}`},
			conformance.Case{Name: "cloud_issue_search_mentioned", Op: "atlassian.jira.issue.search", Input: `{"involvement":"mentioned"}`},
			conformance.Case{Name: "cloud_issue_assign_unknown", Op: "atlassian.jira.issue.assign", Input: `{` + issue + `,"assignee":"712020:nobody"}`, WantError: "invalid_input"},
		)
		cases = append(cases, confluenceCases()...)
		cases = append(cases, jiraUploadCases("cloud")...)
		cases = append(cases, confluenceUploadCases()...)
		cases = append(cases, jiraUpdateCases("cloud", `{"accountId":"`+fakes.JiraAccountID+`"}`, `{"accountId":"`+fakes.JiraOtherAccountID+`"}`, fakes.JiraOtherAccountID)...)
		cases = append(cases, jiraCreateCases("cloud", fakes.JiraOtherAccountID)...)
		conformance.Run(t, conformance.Suite{
			Connector: atlassian.Connector(), Manifest: loadManifest(t), Connection: cloudConn, Cases: cases, Aliases: aliases,
			Backend: func(t testing.TB) *conformance.Backend {
				env := fakes.Start(t)
				return &conformance.Backend{Client: env.Client(), Credential: fakes.JiraCloudCredential, Variant: "cloud_token"}
			},
		})
	})
	t.Run("data_center", func(t *testing.T) {
		cases := append(append(jiraSharedCases("dc"), jiraDownloadCases("dc")...),
			conformance.Case{Name: "dc_issue_assign", Op: "atlassian.jira.issue.assign", Input: `{` + issue + `,"assignee":"` + fakes.JiraOtherUserName + `"}`},
			conformance.Case{Name: "dc_issue_search_mentioned", Op: "atlassian.jira.issue.search", Input: `{"involvement":"mentioned"}`, WantError: "invalid_input"},
		)
		cases = append(cases, jiraUploadCases("dc")...)
		cases = append(cases, confluenceDataCenterCases()...)
		cases = append(cases, jiraUpdateCases("dc", `{"name":"`+fakes.JiraUserName+`"}`, `{"name":"`+fakes.JiraOtherUserName+`"}`, fakes.JiraOtherUserName)...)
		cases = append(cases, jiraCreateCases("dc", fakes.JiraOtherUserName)...)
		conformance.Run(t, conformance.Suite{
			Connector: atlassian.Connector(), Manifest: loadManifest(t), Connection: serverConn, Cases: cases, Aliases: aliases,
			Backend: func(t testing.TB) *conformance.Backend {
				env := fakes.Start(t)
				return &conformance.Backend{Client: env.Client(), Credential: fakes.JiraServerToken, Variant: "server_pat"}
			},
		})
	})
}

// downloadCases are the golden cases of the attachment ops for TestConformance (prefix: the deployment). The
// conformance Ctx runs no file steps, so the download's cases there are the refusals before one; the file step
// itself is tested here with a FileCtx (TestAttachmentDownloadGolden) and against the fake (TestAttachmentMediaRedirect).
func jiraDownloadCases(prefix string) []conformance.Case {
	att := func(issueID, attID string) string {
		return `{` + kel + `,"issue":"` + issueID + `","attachment":"` + attID + `"}`
	}
	cases := []conformance.Case{
		{Name: prefix + "_attachment_list", Op: "atlassian.jira.attachment.list", Input: `{` + issue + `}`},
		{Name: prefix + "_attachment_list_other_project", Op: "atlassian.jira.attachment.list",
			Input: `{"project":"` + fakes.JiraProjectOps + `","issue":"` + fakes.JiraIssuePlain + `"}`, WantError: "not_found"},
	}
	if prefix == "cloud" {
		return append(cases,
			conformance.Case{Name: "cloud_attachment_download_other_issue", Op: "atlassian.jira.attachment.download",
				Input: att(fakes.JiraIssuePlain, fakes.JiraAttachmentOps), WantError: "file_not_in_target"},
			conformance.Case{Name: "cloud_attachment_download_bad_deliver", Op: "atlassian.jira.attachment.download",
				Input: `{` + issue + `,"attachment":"` + fakes.JiraAttachmentText + `","deliver":"path"}`, WantError: "invalid_input"},
		)
	}
	return append(cases, conformance.Case{Name: "dc_attachment_download", Op: "atlassian.jira.attachment.download",
		Input: att(fakes.JiraIssuePlain, fakes.JiraAttachmentText), WantError: "upload_unsupported"})
}

// Confluence inputs: the ENG space and its "Release process" page.
const (
	eng     = `"space":"` + fakes.ConfluenceSpaceEng + `"`
	release = eng + `,"page":"` + fakes.ConfluencePageRelease + `"`
)

// confluenceCases are the golden cases of the Confluence surface on the Cloud site: reads first, then the writes
// (each changes the fake, which later reads would show). Every page op checks the page's space; search never takes
// CQL; an update needs the version the caller read.
func confluenceCases() []conformance.Case {
	c := func(name, op, input string, pages int, wantErr string) conformance.Case {
		return conformance.Case{Name: "confluence_" + name, Op: "atlassian.confluence." + op, Input: input, Pages: pages, WantError: wantErr}
	}
	otherSpace := `"space":"` + fakes.ConfluenceSpaceOps + `","page":"` + fakes.ConfluencePageRelease + `"`
	hidden := `"space":"` + fakes.ConfluenceSpaceHidden + `","page":"` + fakes.ConfluencePageHidden + `"`
	att := func(page, id string) string { return `{` + eng + `,"page":"` + page + `","attachment":"` + id + `"}` }
	return []conformance.Case{
		c("space_list", "space.list", `{}`, 0, ""),
		c("space_list_paged", "space.list", `{"limit":1,"fields":"full"}`, 1, ""),
		c("space_get", "space.get", `{`+eng+`,"fields":"full"}`, 0, ""),
		c("space_get_hidden", "space.get", `{"space":"`+fakes.ConfluenceSpaceHidden+`"}`, 0, "not_found"),
		c("space_get_key", "space.get", `{"space":"ENG"}`, 0, "invalid_input"),

		c("page_get", "page.get", `{`+release+`}`, 0, ""),
		c("page_get_minimal", "page.get", `{`+release+`,"fields":"minimal"}`, 0, ""),
		c("page_get_full", "page.get", `{`+release+`,"fields":"full"}`, 0, ""),
		c("page_get_injection", "page.get", `{`+eng+`,"page":"`+fakes.ConfluencePageInject+`"}`, 0, ""),
		c("page_get_other_space", "page.get", `{`+otherSpace+`}`, 0, "not_found"),
		c("page_get_hidden", "page.get", `{`+hidden+`}`, 0, "not_found"),

		c("page_search_text", "page.search", `{`+eng+`,"text":"release"}`, 0, ""),
		c("page_search_all_spaces", "page.search", `{"label":"process","fields":"full"}`, 0, ""),
		c("page_search_paged", "page.search", `{`+eng+`,"limit":1,"fields":"minimal"}`, 2, ""),
		// A value that tries to close the quote and widen the query stays one quoted value.
		c("page_search_quote", "page.search", `{"title":"x\" OR space.id = 98307 OR title ~ \"y"}`, 0, ""),
		c("page_search_unbounded", "page.search", `{}`, 0, "invalid_input"),
		// The account's involvement (fixed CQL with currentUser()) and since (relative to now), alone or with the
		// other filters; hits name who created the page and who made its current version.
		c("page_search_mentioned", "page.search", `{"involvement":"mentioned"}`, 0, ""),
		c("page_search_creator", "page.search", `{"involvement":"creator","fields":"full"}`, 0, ""),
		c("page_search_contributor_space", "page.search", `{`+eng+`,"involvement":"contributor","label":"release"}`, 0, ""),
		c("page_search_since", "page.search", `{"since":"2026-01-12T12:00:00Z"}`, 0, ""),
		// A since search reads the account's time zone once; its next page sends the same CQL (the op's cursor
		// carries the date).
		c("page_search_since_paged", "page.search", `{"since":"2026-01-11T00:00:00Z","limit":2,"fields":"minimal"}`, 1, ""),
		c("page_search_contributor_since", "page.search", `{"involvement":"contributor","since":"2026-01-12T11:30:00Z","fields":"minimal"}`, 0, ""),
		c("page_search_involvement_unknown", "page.search", `{"involvement":"watcher"}`, 0, "invalid_input"),
		c("page_search_since_offset", "page.search", `{"since":"2026-01-12T12:00:00+01:00"}`, 0, "invalid_input"),
		c("page_search_label_space", "page.search", `{"label":"two words"}`, 0, "invalid_input"),

		c("children_list", "page.children.list", `{`+eng+`,"page":"`+fakes.ConfluencePageHome+`"}`, 0, ""),
		c("children_list_paged", "page.children.list", `{`+eng+`,"page":"`+fakes.ConfluencePageHome+`","limit":1}`, 1, ""),
		c("children_list_other_space", "page.children.list", `{"space":"`+fakes.ConfluenceSpaceOps+`","page":"`+fakes.ConfluencePageHome+`"}`, 0, "not_found"),

		c("comment_list", "page.comment.list", `{`+release+`}`, 0, ""),
		c("comment_list_hidden", "page.comment.list", `{`+hidden+`}`, 0, "not_found"),

		c("attachment_list", "attachment.list", `{`+release+`}`, 0, ""),
		c("attachment_list_other_space", "attachment.list", `{`+otherSpace+`}`, 0, "not_found"),
		c("attachment_get", "attachment.get", att(fakes.ConfluencePageRelease, fakes.ConfluenceAttachmentNotes), 0, ""),
		c("attachment_get_other_page", "attachment.get", att(fakes.ConfluencePageHome, fakes.ConfluenceAttachmentNotes), 0, "not_found"),
		c("attachment_get_bad_id", "attachment.get", att(fakes.ConfluencePageRelease, "3002"), 0, "invalid_input"),
		// The conformance Ctx runs no file steps: the download's cases are the refusals before one (the file step is
		// tested against the fake in download_test.go).
		c("attachment_download_other_page", "attachment.download", att(fakes.ConfluencePageHome, fakes.ConfluenceAttachmentNotes), 0, "not_found"),
		c("attachment_download_bad_deliver", "attachment.download", `{`+release+`,"attachment":"`+fakes.ConfluenceAttachmentNotes+`","deliver":"path"}`, 0, "invalid_input"),

		c("page_create", "page.create", `{`+eng+`,"title":"Incident review","body":"<p>What happened.</p>","parent":"`+fakes.ConfluencePageHome+`"}`, 0, ""),
		c("page_create_top", "page.create", `{`+eng+`,"title":"Glossary","body":"Terms we use."}`, 0, ""),
		c("page_create_duplicate", "page.create", `{`+eng+`,"title":"Release process","body":"<p>again</p>"}`, 0, "invalid_input"),
		c("page_create_parent_other_space", "page.create", `{`+eng+`,"title":"Elsewhere","body":"<p>x</p>","parent":"`+fakes.ConfluencePageRunbook+`"}`, 0, "not_found"),
		c("page_create_blank", "page.create", `{`+eng+`,"title":"Blank","body":"   "}`, 0, "invalid_input"),

		c("page_update", "page.update", `{`+release+`,"version":5,"body":"<h2>Steps</h2><ol><li>Freeze.</li><li>Tag the release.</li></ol>","message":"add the freeze"}`, 0, ""),
		c("page_update_stale", "page.update", `{`+release+`,"version":5,"title":"Release steps"}`, 0, "conflict"),
		c("page_update_title", "page.update", `{`+release+`,"version":6,"title":"Release steps"}`, 0, ""),
		c("page_update_same", "page.update", `{`+release+`,"version":7,"title":"Release steps"}`, 0, ""),
		c("page_update_nothing", "page.update", `{`+release+`,"version":7}`, 0, "invalid_input"),
		c("page_update_other_space", "page.update", `{`+otherSpace+`,"version":7,"title":"x"}`, 0, "not_found"),

		c("comment_create", "page.comment.create", `{`+release+`,"body":"<p>Freeze moved to Friday.</p>"}`, 0, ""),
		c("comment_create_blank", "page.comment.create", `{`+release+`,"body":" "}`, 0, "invalid_input"),
		c("comment_create_other_space", "page.comment.create", `{`+otherSpace+`,"body":"hi"}`, 0, "not_found"),
	}
}

// confluenceUploadCases are the cases of atlassian.confluence.attachment.upload, run last with the other uploads.
func confluenceUploadCases() []conformance.Case {
	c := func(name, input, wantErr string, stage *conformance.StagedFile) conformance.Case {
		return conformance.Case{Name: "confluence_" + name, Op: "atlassian.confluence.attachment.upload", Input: input, WantError: wantErr, Stage: stage}
	}
	file := `"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}`
	return []conformance.Case{
		c("attachment_upload", `{`+release+`,`+file+`}`, "", nil),
		c("attachment_upload_same_name", `{`+release+`,`+file+`}`, "invalid_input", nil),
		c("attachment_upload_other_space", `{"space":"`+fakes.ConfluenceSpaceOps+`","page":"`+fakes.ConfluencePageRelease+`",`+file+`}`, "not_found", nil),
		c("attachment_upload_no_file", `{`+release+`}`, "invalid_input", nil),
	}
}

// confluenceDataCenterCases: on a Jira Data Center connection every Confluence op refuses before any request
// (Confluence Data Center is another server and is not supported).
func confluenceDataCenterCases() []conformance.Case {
	var out []conformance.Case
	for _, c := range []struct{ op, input string }{
		{"space.list", `{}`},
		{"space.get", `{` + eng + `}`},
		{"page.get", `{` + release + `}`},
		{"page.search", `{"text":"release"}`},
		{"page.children.list", `{` + release + `}`},
		{"page.comment.list", `{` + release + `}`},
		{"attachment.list", `{` + release + `}`},
		{"attachment.get", `{` + release + `,"attachment":"` + fakes.ConfluenceAttachmentNotes + `"}`},
		{"attachment.download", `{` + release + `,"attachment":"` + fakes.ConfluenceAttachmentNotes + `"}`},
		{"page.create", `{` + eng + `,"title":"T","body":"<p>b</p>"}`},
		{"page.update", `{` + release + `,"version":5,"title":"T"}`},
		{"page.comment.create", `{` + release + `,"body":"<p>b</p>"}`},
		{"attachment.upload", `{` + release + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`},
	} {
		out = append(out, conformance.Case{Name: "dc_confluence_" + strings.ReplaceAll(c.op, ".", "_"),
			Op: "atlassian.confluence." + c.op, Input: c.input, WantError: "invalid_input"})
	}
	return out
}
