package gitlab_test

import (
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/kit"
)

const (
	widgets = `"project":42`
	issue1  = widgets + `,"iid":1`
	mr1     = widgets + `,"iid":1`
	api     = `"project":45`
	review  = api + `,"iid":1`
	headA   = `"sha":"1111111111111111111111111111111111111111"`
	headB   = `"sha":"2222222222222222222222222222222222222222"`
	moved   = `"sha":"4444444444444444444444444444444444444444"`
)

// connection is the connection every test runs on: GitLab.com through the fake.
var connection = kit.Connection{ID: "con_conformance", Label: "work", Connector: gitlab.ID, Config: map[string]string{"host": fakes.HostGitLab},
	Account: "7001"}

// suite is the conformance suite against the GitLab fake with the api-scoped token.
func suite(t *testing.T) conformance.Suite {
	return conformance.Suite{
		Connector:  gitlab.Connector(),
		Manifest:   loadManifest(t),
		Connection: connection,
		Backend: func(t testing.TB) *conformance.Backend {
			env := fakes.Start(t)
			return &conformance.Backend{Client: env.Client(), Credential: fakes.GitLabToken}
		},
	}
}

// TestConformance runs the conformance kit (09 Conformance kit) against the GitLab fake: manifest lint, the Go ops
// against the manifest, golden cases for every op (testdata/gitlab), read safety, secrets and targets.
func TestConformance(t *testing.T) {
	s := suite(t)
	s.Cases = []conformance.Case{
		{Name: "user_get", Op: "gitlab.user.get", Input: `{}`},

		{Name: "project_list", Op: "gitlab.project.list", Input: `{}`},
		{Name: "project_list_archived", Op: "gitlab.project.list", Input: `{"include_archived":true,"fields":"full"}`},
		{Name: "project_list_paged", Op: "gitlab.project.list", Input: `{"include_archived":true,"limit":1,"fields":"minimal"}`, Pages: 1},
		{Name: "project_list_search", Op: "gitlab.project.list", Input: `{"search":"widg"}`},
		{Name: "project_get", Op: "gitlab.project.get", Input: `{` + widgets + `,"fields":"full"}`},
		{Name: "project_get_other_account", Op: "gitlab.project.get", Input: `{"project":43}`, WantError: "not_found"},
		{Name: "project_get_path", Op: "gitlab.project.get", Input: `{"project":"kelso-test/widgets"}`, WantError: "invalid_input"},
		{Name: "project_get_zero", Op: "gitlab.project.get", Input: `{"project":0}`, WantError: "invalid_input"},

		{Name: "issue_list", Op: "gitlab.issue.list", Input: `{` + widgets + `}`},
		{Name: "issue_list_all_paged", Op: "gitlab.issue.list", Input: `{` + widgets + `,"state":"all","limit":2,"fields":"minimal"}`, Pages: 1},
		{Name: "issue_list_closed_full", Op: "gitlab.issue.list", Input: `{` + widgets + `,"state":"closed","fields":"full"}`},
		{Name: "issue_list_labels", Op: "gitlab.issue.list", Input: `{` + widgets + `,"labels":["bug"],"order_by":"updated_at"}`},
		{Name: "issue_list_bad_label", Op: "gitlab.issue.list", Input: `{` + widgets + `,"labels":["a,b"]}`, WantError: "invalid_input"},
		{Name: "issue_list_not_found", Op: "gitlab.issue.list", Input: `{"project":43}`, WantError: "not_found"},
		{Name: "issue_get", Op: "gitlab.issue.get", Input: `{` + issue1 + `}`},
		{Name: "issue_get_full", Op: "gitlab.issue.get", Input: `{` + widgets + `,"iid":3,"fields":"full"}`},
		{Name: "issue_get_injection", Op: "gitlab.issue.get", Input: `{` + widgets + `,"iid":2}`},
		{Name: "issue_get_not_found", Op: "gitlab.issue.get", Input: `{` + widgets + `,"iid":999}`, WantError: "not_found"},
		{Name: "issue_get_unknown_field", Op: "gitlab.issue.get", Input: `{` + issue1 + `,"x":1}`, WantError: "invalid_input"},

		{Name: "issue_note_list", Op: "gitlab.issue.note.list", Input: `{` + issue1 + `}`},
		{Name: "issue_note_list_desc_paged", Op: "gitlab.issue.note.list", Input: `{` + issue1 + `,"sort":"desc","limit":1}`, Pages: 1},
		{Name: "issue_note_list_not_found", Op: "gitlab.issue.note.list", Input: `{` + widgets + `,"iid":999}`, WantError: "not_found"},
		{Name: "issue_note_create", Op: "gitlab.issue.note.create", Input: `{` + issue1 + `,"body":"Thanks, reproduced on main.\nWorking on a fix."}`},
		{Name: "issue_note_create_internal", Op: "gitlab.issue.note.create", Input: `{` + issue1 + `,"body":"Root cause is in the loader.","internal":true}`},
		// Quick actions are refused before anything is sent: GitLab would run them past policy (the fake runs them).
		{Name: "issue_note_create_quick_action", Op: "gitlab.issue.note.create", Input: `{` + issue1 + `,"body":"Root cause is in the loader.\n/label ~triaged"}`, WantError: "invalid_input"},
		{Name: "issue_note_create_quick_action_crlf", Op: "gitlab.issue.note.create", Input: `{` + issue1 + `,"body":"Done.\r\n/close"}`, WantError: "invalid_input"},
		{Name: "mr_note_create_quick_action_indented", Op: "gitlab.mr.note.create", Input: `{` + mr1 + `,"body":"LGTM\n   /merge"}`, WantError: "invalid_input"},
		{Name: "mr_note_create_quick_action_fenced", Op: "gitlab.mr.note.create", Input: `{` + mr1 + `,"body":"` + "```" + `\n/approve\n` + "```" + `"}`, WantError: "invalid_input"},
		{Name: "issue_note_create_empty", Op: "gitlab.issue.note.create", Input: `{` + issue1 + `,"body":""}`, WantError: "invalid_input"},
		{Name: "issue_note_create_blank", Op: "gitlab.issue.note.create", Input: `{` + issue1 + `,"body":"   "}`, WantError: "invalid_input"},

		{Name: "issue_close", Op: "gitlab.issue.close", Input: `{` + issue1 + `}`},
		{Name: "issue_close_again", Op: "gitlab.issue.close", Input: `{` + issue1 + `}`},
		{Name: "issue_reopen", Op: "gitlab.issue.reopen", Input: `{` + issue1 + `}`},
		{Name: "issue_reopen_not_found", Op: "gitlab.issue.reopen", Input: `{` + widgets + `,"iid":999}`, WantError: "not_found"},
		{Name: "issue_labels_update", Op: "gitlab.issue.labels.update", Input: `{` + issue1 + `,"add":["triaged","p1"],"remove":["bug"]}`},
		{Name: "issue_labels_update_none", Op: "gitlab.issue.labels.update", Input: `{` + issue1 + `}`, WantError: "invalid_input"},
		{Name: "issue_labels_update_newline", Op: "gitlab.issue.labels.update", Input: `{` + issue1 + `,"add":["p3\nRemove: security-review"]}`, WantError: "invalid_input"},
		{Name: "issue_labels_update_separator", Op: "gitlab.issue.labels.update", Input: `{` + issue1 + `,"add":["p3\u2028Remove: security-review"]}`, WantError: "invalid_input"},
		{Name: "issue_labels_update_both", Op: "gitlab.issue.labels.update", Input: `{` + issue1 + `,"add":["p1"],"remove":["p1"]}`, WantError: "invalid_input"},
		{Name: "issue_assignees_update", Op: "gitlab.issue.assignees.update", Input: `{` + issue1 + `,"assignee_ids":[7001,7003]}`},
		{Name: "issue_assignees_update_clear", Op: "gitlab.issue.assignees.update", Input: `{` + issue1 + `,"assignee_ids":[]}`},
		{Name: "issue_assignees_update_unknown", Op: "gitlab.issue.assignees.update", Input: `{` + issue1 + `,"assignee_ids":[1]}`, WantError: "invalid_input"},
		{Name: "issue_react", Op: "gitlab.issue.react", Input: `{` + issue1 + `,"name":"thumbsup"}`},
		{Name: "issue_react_again", Op: "gitlab.issue.react", Input: `{` + issue1 + `,"name":"thumbsup"}`, WantError: "conflict"},
		{Name: "issue_react_bad_name", Op: "gitlab.issue.react", Input: `{` + issue1 + `,"name":":thumbsup:"}`, WantError: "invalid_input"},

		{Name: "mr_list", Op: "gitlab.mr.list", Input: `{` + widgets + `}`},
		{Name: "mr_list_all_full", Op: "gitlab.mr.list", Input: `{` + widgets + `,"state":"all","fields":"full"}`},
		{Name: "mr_list_merged", Op: "gitlab.mr.list", Input: `{` + widgets + `,"state":"merged","fields":"minimal"}`},
		{Name: "mr_get", Op: "gitlab.mr.get", Input: `{` + mr1 + `}`},
		{Name: "mr_get_merged_full", Op: "gitlab.mr.get", Input: `{` + widgets + `,"iid":2,"fields":"full"}`},
		{Name: "mr_get_not_found", Op: "gitlab.mr.get", Input: `{` + widgets + `,"iid":999}`, WantError: "not_found"},
		{Name: "mr_note_list", Op: "gitlab.mr.note.list", Input: `{` + mr1 + `}`},
		{Name: "mr_note_create", Op: "gitlab.mr.note.create", Input: `{` + mr1 + `,"body":"Addressed the nit, please take another look."}`},
		{Name: "mr_close", Op: "gitlab.mr.close", Input: `{` + mr1 + `}`},
		{Name: "mr_reopen", Op: "gitlab.mr.reopen", Input: `{` + mr1 + `}`},
		{Name: "mr_labels_update", Op: "gitlab.mr.labels.update", Input: `{` + mr1 + `,"add":["needs-review"]}`},
		{Name: "mr_assignees_update", Op: "gitlab.mr.assignees.update", Input: `{` + mr1 + `,"assignee_ids":[7003]}`},
		{Name: "mr_react", Op: "gitlab.mr.react", Input: `{` + mr1 + `,"name":"tada"}`},

		// User-scoped lists: the account's involvement, across its projects or within one.
		{Name: "issue_list_assigned", Op: "gitlab.issue.list", Input: `{"involvement":"assignee"}`},
		{Name: "issue_list_authored_project", Op: "gitlab.issue.list", Input: `{` + widgets + `,"involvement":"author","state":"all"}`},
		{Name: "issue_list_reviewer", Op: "gitlab.issue.list", Input: `{"involvement":"reviewer"}`, WantError: "invalid_input"},
		{Name: "issue_list_unscoped", Op: "gitlab.issue.list", Input: `{}`, WantError: "invalid_input"},
		{Name: "mr_list_assigned", Op: "gitlab.mr.list", Input: `{"involvement":"assignee"}`},
		{Name: "mr_list_reviewer", Op: "gitlab.mr.list", Input: `{"involvement":"reviewer"}`},
		{Name: "mr_list_reviewer_project", Op: "gitlab.mr.list", Input: `{` + widgets + `,"involvement":"reviewer","account":7001}`},
		{Name: "mr_list_reviewer_other", Op: "gitlab.mr.list", Input: `{"involvement":"reviewer","account":7002}`, WantError: "invalid_input"},
		{Name: "mr_list_account_without_reviewer", Op: "gitlab.mr.list", Input: `{"involvement":"author","account":7001}`, WantError: "invalid_input"},
		{Name: "mr_list_authored", Op: "gitlab.mr.list", Input: `{"involvement":"author","state":"all","fields":"minimal"}`},

		// The merge request view: head pipeline and conflicts.
		{Name: "mr_get_review", Op: "gitlab.mr.get", Input: `{` + review + `,"fields":"full"}`},
		{Name: "mr_get_conflicts", Op: "gitlab.mr.get", Input: `{` + api + `,"iid":2}`},

		// Approvals, pinned to the reviewed head.
		{Name: "mr_approvals_get", Op: "gitlab.mr.approvals.get", Input: `{` + review + `}`},
		{Name: "mr_approve_own", Op: "gitlab.mr.approve", Input: `{` + mr1 + `,` + headA + `}`, WantError: "conflict"},
		{Name: "mr_approve_head_moved", Op: "gitlab.mr.approve", Input: `{` + review + `,` + moved + `}`, WantError: "conflict"},
		{Name: "mr_approve_bad_sha", Op: "gitlab.mr.approve", Input: `{` + review + `,"sha":"main"}`, WantError: "invalid_input"},
		{Name: "mr_approve", Op: "gitlab.mr.approve", Input: `{` + review + `,` + headB + `}`},
		{Name: "mr_approve_again", Op: "gitlab.mr.approve", Input: `{` + review + `,` + headB + `}`},
		{Name: "mr_approvals_get_approved", Op: "gitlab.mr.approvals.get", Input: `{` + review + `}`},
		{Name: "mr_unapprove", Op: "gitlab.mr.unapprove", Input: `{` + review + `}`},
		{Name: "mr_unapprove_again", Op: "gitlab.mr.unapprove", Input: `{` + review + `}`},

		// The account's to-dos. The approval above (mr_approve) resolved the review request, as GitLab does.
		{Name: "todo_list", Op: "gitlab.todo.list", Input: `{}`},
		{Name: "todo_list_done", Op: "gitlab.todo.list", Input: `{"state":"done","fields":"full"}`},
		{Name: "todo_list_project", Op: "gitlab.todo.list", Input: `{` + api + `,"action":"review_requested","state":"done"}`},
		{Name: "todo_list_bad_action", Op: "gitlab.todo.list", Input: `{"action":"anything"}`, WantError: "invalid_input"},
		{Name: "todo_done", Op: "gitlab.todo.done", Input: `{"todo":8002}`},
		{Name: "todo_done_again", Op: "gitlab.todo.done", Input: `{"todo":8002}`},
		{Name: "todo_done_not_found", Op: "gitlab.todo.done", Input: `{"todo":9999}`, WantError: "not_found"},

		// Pipelines and jobs (1.7.0).
		{Name: "mr_pipeline_list", Op: "gitlab.mr.pipeline.list", Input: `{` + mr1 + `}`},
		{Name: "mr_pipeline_list_paged", Op: "gitlab.mr.pipeline.list", Input: `{` + mr1 + `,"limit":1,"fields":"minimal"}`, Pages: 1},
		{Name: "mr_pipeline_list_review_full", Op: "gitlab.mr.pipeline.list", Input: `{` + review + `,"fields":"full"}`},
		{Name: "mr_pipeline_list_not_found", Op: "gitlab.mr.pipeline.list", Input: `{` + widgets + `,"iid":999}`, WantError: "not_found"},
		{Name: "pipeline_job_list", Op: "gitlab.pipeline.job.list", Input: `{` + widgets + `,"pipeline":9001}`},
		{Name: "pipeline_job_list_failed_retried", Op: "gitlab.pipeline.job.list", Input: `{` + widgets + `,"pipeline":9001,"status":["failed"],"include_retried":true,"fields":"full"}`},
		{Name: "pipeline_job_list_paged", Op: "gitlab.pipeline.job.list", Input: `{` + widgets + `,"pipeline":9001,"limit":2}`, Pages: 1},
		{Name: "pipeline_job_list_review", Op: "gitlab.pipeline.job.list", Input: `{` + api + `,"pipeline":9101,"fields":"standard"}`},
		{Name: "pipeline_job_list_other_project", Op: "gitlab.pipeline.job.list", Input: `{` + widgets + `,"pipeline":9101}`, WantError: "not_found"},
		{Name: "pipeline_job_list_bad_status", Op: "gitlab.pipeline.job.list", Input: `{` + widgets + `,"pipeline":9001,"status":["broken"]}`, WantError: "invalid_input"},

		// The work item hierarchy over GraphQL (1.7.0).
		{Name: "issue_children_list", Op: "gitlab.issue.children.list", Input: `{` + issue1 + `,"fields":"full"}`},
		{Name: "issue_children_list_paged", Op: "gitlab.issue.children.list", Input: `{` + issue1 + `,"limit":1}`, Pages: 1},
		{Name: "issue_children_list_progress", Op: "gitlab.issue.children.list", Input: `{` + widgets + `,"iid":3}`},
		{Name: "issue_children_list_none", Op: "gitlab.issue.children.list", Input: `{` + widgets + `,"iid":2}`},
		{Name: "issue_children_list_not_found", Op: "gitlab.issue.children.list", Input: `{` + widgets + `,"iid":999}`, WantError: "not_found"},
		{Name: "issue_children_list_other_account", Op: "gitlab.issue.children.list", Input: `{"project":43,"iid":1}`, WantError: "not_found"},
		{Name: "issue_parent_get", Op: "gitlab.issue.parent.get", Input: `{` + issue1 + `}`},
		{Name: "issue_parent_get_task", Op: "gitlab.issue.parent.get", Input: `{` + widgets + `,"iid":11}`},
		{Name: "issue_parent_get_none", Op: "gitlab.issue.parent.get", Input: `{` + widgets + `,"iid":2}`, WantError: "not_found"},

		// Links between items (1.8.0): !1 closes #1 of its project and #1 of the API project (ids only).
		{Name: "mr_closing_issue_list", Op: "gitlab.mr.closing_issue.list", Input: `{` + mr1 + `}`},
		{Name: "mr_closing_issue_list_paged", Op: "gitlab.mr.closing_issue.list", Input: `{` + mr1 + `,"limit":1}`, Pages: 1},
		{Name: "mr_closing_issue_list_none", Op: "gitlab.mr.closing_issue.list", Input: `{` + widgets + `,"iid":2}`},
		// !2 of the API project closes #1 there and an external tracker's issue (a string id): withheld.
		{Name: "mr_closing_issue_list_external", Op: "gitlab.mr.closing_issue.list", Input: `{` + api + `,"iid":2}`},
		{Name: "mr_closing_issue_list_not_found", Op: "gitlab.mr.closing_issue.list", Input: `{` + widgets + `,"iid":999}`, WantError: "not_found"},

		{Name: "note_list", Op: "gitlab.note.list", Input: `{` + widgets + `}`},
		{Name: "note_list_paged", Op: "gitlab.note.list", Input: `{` + widgets + `,"limit":1,"fields":"full"}`, Pages: 1},
		{Name: "note_list_not_found", Op: "gitlab.note.list", Input: `{"project":43}`, WantError: "not_found"},

		// Field updates: widgets#3, which no case above changes. Only fields that differ are sent; null clears.
		{Name: "issue_update", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{"title":"Retry uploads with backoff","due_date":"2026-12-24","labels":["p1","backend"],"assignee_ids":[7001],"milestone_id":7302},"if_updated_at":"2026-01-09T16:00:00.000Z"}`},
		{Name: "issue_update_unchanged", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{"due_date":"2026-12-24","labels":["backend","p1"],"milestone_id":7302},"if_updated_at":"2026-01-15T09:30:00.000Z"}`},
		// A retry after the update went through (the issue's update time moved on): nothing differs, so it succeeds.
		{Name: "issue_update_retry", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{"title":"Retry uploads with backoff","assignee_ids":[7001]},"if_updated_at":"2026-01-09T16:00:00.000Z"}`},
		{Name: "issue_update_clear", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{"description":null,"due_date":null,"labels":null,"assignee_ids":[],"milestone_id":null},"if_updated_at":"2026-01-15T09:30:00.000Z"}`},
		{Name: "issue_update_reopen", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{"state_event":"reopen"},"if_updated_at":"2026-01-15T09:30:00.000Z"}`},
		// Confidentiality changes who can read the issue: not a field of this update.
		{Name: "issue_update_confidential", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{"confidential":true},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
		{Name: "issue_update_not_member", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{"assignee_ids":[7004]},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
		{Name: "issue_update_bad_milestone", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{"milestone_id":7399},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
		// The run as approved (RunOnly, no preview gate): what the preview refuses, Run refuses too, nothing written.
		{Name: "issue_update_not_member_run", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{"title":"x","assignee_ids":[7004]},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input", RunOnly: true},
		{Name: "issue_update_bad_milestone_run", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{"title":"x","milestone_id":7399},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input", RunOnly: true},
		{Name: "issue_update_conflict", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{"title":"x"},"if_updated_at":"2020-01-01T00:00:00Z"}`, WantError: "conflict"},
		{Name: "issue_update_no_if_updated_at", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{"title":"x"}}`, WantError: "invalid_input"},
		{Name: "issue_update_quick_action", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{"description":"Steps.\n/close"},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
		{Name: "issue_update_bad_date", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{"due_date":"24.12.2026"},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
		{Name: "issue_update_clear_title", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{"title":null},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
		{Name: "issue_update_no_fields", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
		{Name: "issue_update_unknown_field", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":3,"fields":{"weight":3},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
		{Name: "issue_update_not_found", Op: "gitlab.issue.update", Input: `{` + widgets + `,"iid":999,"fields":{"title":"x"},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "not_found"},
		{Name: "project_member_list", Op: "gitlab.project.member.list", Input: `{` + widgets + `}`},
		{Name: "project_member_list_users", Op: "gitlab.project.member.list", Input: `{` + widgets + `,"users":[7001,7004]}`},
		{Name: "milestone_get", Op: "gitlab.milestone.get", Input: `{` + widgets + `,"milestone":7302}`},
		{Name: "milestone_get_not_found", Op: "gitlab.milestone.get", Input: `{` + widgets + `,"milestone":7399}`, WantError: "not_found"},

		// The merge, last: it changes !1 for good. A moved head, a conflict or a closed merge request is refused
		// before the merge is sent; a repeat at the merged head is a no-op.
		{Name: "mr_merge_head_moved", Op: "gitlab.mr.merge", Input: `{` + mr1 + `,` + moved + `}`, WantError: "conflict"},
		{Name: "mr_merge_conflicts", Op: "gitlab.mr.merge", Input: `{` + api + `,"iid":2,"sha":"3333333333333333333333333333333333333333"}`, WantError: "conflict"},
		{Name: "mr_merge_merged_elsewhere", Op: "gitlab.mr.merge", Input: `{` + widgets + `,"iid":2,` + moved + `,"squash":true}`, WantError: "conflict"},
		{Name: "mr_merge", Op: "gitlab.mr.merge", Input: `{` + mr1 + `,` + headA + `}`},
		{Name: "mr_merge_again", Op: "gitlab.mr.merge", Input: `{` + mr1 + `,` + headA + `}`},
	}
	s.Cases = append(s.Cases, downloadCases()...) // download_test.go
	s.Cases = append(s.Cases, uploadCases()...)   // download_test.go
	s.Cases = append(s.Cases, []conformance.Case{
		// New issues (1.12.0), after everything that lists or reads one. The assignees are named, and refused when not
		// members; a description line starting with "/" is refused.
		{Name: "issue_create", Op: "gitlab.issue.create", Input: `{` + widgets + `,"title":"Uploader drops the last chunk","description":"Seen with files over 8 MiB.\n\nRetry does not help.","labels":["bug","uploads"],"assignee_ids":[7001]}`},
		{Name: "issue_create_minimal", Op: "gitlab.issue.create", Input: `{` + api + `,"title":"Document the retry header"}`},
		{Name: "issue_create_not_member", Op: "gitlab.issue.create", Input: `{` + widgets + `,"title":"x","assignee_ids":[7004]}`, WantError: "invalid_input"},
		{Name: "issue_create_not_member_run", Op: "gitlab.issue.create", Input: `{` + widgets + `,"title":"x","assignee_ids":[7004]}`, WantError: "invalid_input", RunOnly: true},
		{Name: "issue_create_quick_action", Op: "gitlab.issue.create", Input: `{` + widgets + `,"title":"x","description":"Steps.\n/close"}`, WantError: "invalid_input"},
		{Name: "issue_create_empty_title", Op: "gitlab.issue.create", Input: `{` + widgets + `,"title":""}`, WantError: "invalid_input"},
		{Name: "issue_create_label_comma", Op: "gitlab.issue.create", Input: `{` + widgets + `,"title":"x","labels":["a,b"]}`, WantError: "invalid_input"},
		{Name: "issue_create_path", Op: "gitlab.issue.create", Input: `{"project":"kelso-test/widgets","title":"x"}`, WantError: "invalid_input"},
		{Name: "issue_create_not_found", Op: "gitlab.issue.create", Input: `{"project":43,"title":"x"}`, WantError: "not_found"},
	}...)
	s.Aliases = map[string]map[string][]string{
		"project": {"42": {"042", "0042"}},
	}
	conformance.Run(t, s)
}
