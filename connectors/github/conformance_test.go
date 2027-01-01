package github_test

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// loadManifest decodes the first-party manifest the gateway and the broker load (unknown fields are an error).
func loadManifest(t testing.TB) manifest.Manifest {
	t.Helper()
	mf, err := manifests.Get(github.ID, github.Major)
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

const (
	widgets = `"owner":"kelso-test","name":"widgets"`
	head    = "1111111111111111111111111111111111111111" // the fixture pull request's head
	// siteHead is the head of the pull request in "site" that requests the account's review.
	siteHead = "4444444444444444444444444444444444444444"
)

// TestConformance runs the conformance kit (09 Conformance kit) against the GitHub fake: manifest lint, the Go ops
// against the manifest, golden cases for every op (testdata/github), read safety, secrets and targets.
//
// The goldens avoid fixtures that carry canary content (issue 4's leaked token): golden files are committed, and a
// canary in them would trip secret scanners.
// repoOnlyToken is the conformance run's token: GitHubLogin with the repo scope only.
var repoOnlyToken = canary.GitHubPAT("repo-only")

// sealedGuide is the sha github.file.get gives in this suite for content at path of widgets.
func sealedGuide(path string, content []byte) string {
	return conformance.SealedValue(kit.Connection{ID: "con_conformance"}, fakes.GitBlobID(content), "github.blob.sha", "kelso-test/widgets", path)
}

func TestConformance(t *testing.T) {
	conformance.Run(t, conformance.Suite{
		Connector: github.Connector(),
		Manifest:  loadManifest(t),
		Backend: func(t testing.TB) *conformance.Backend {
			// A token with only the repo scope, the scope the manifest requests (the shared fixture token also
			// holds read:org): every op works with it.
			env := fakes.Start(t)
			env.Tokens.Add(repoOnlyToken, fakes.Grant{Service: fakes.ServiceGitHub, Account: fakes.GitHubLogin,
				Scopes: []string{"repo"}, Expires: time.Now().Add(time.Hour)})
			return &conformance.Backend{Client: env.Client(), Credential: repoOnlyToken}
		},
		Cases: append(downloadCases(), []conformance.Case{ // download_test.go
			{Name: "user_get", Op: "github.user.get", Input: `{}`},

			{Name: "repo_list", Op: "github.repo.list", Input: `{}`},
			{Name: "repo_list_paged", Op: "github.repo.list", Input: `{"limit":1,"fields":"minimal"}`, Pages: 2},
			{Name: "repo_get", Op: "github.repo.get", Input: `{` + widgets + `,"fields":"full"}`},
			{Name: "repo_get_not_found", Op: "github.repo.get", Input: `{"owner":"kelso-test","name":"nope"}`, WantError: "not_found"},
			{Name: "repo_get_dot_name", Op: "github.repo.get", Input: `{"owner":"kelso-test","name":".."}`, WantError: "invalid_input"},
			{Name: "link_repo", Op: "github.link.resolve", Input: `{"link":"https://github.com/Kelso-Test/Widgets"}`},
			{Name: "link_review_comment", Op: "github.link.resolve", Input: `{"link":"https://github.com/kelso-test/widgets/pull/3/files#r701"}`},
			{Name: "link_not_found", Op: "github.link.resolve", Input: `{"link":"https://github.com/kelso-test/nope/issues/1"}`, WantError: "not_found"},
			{Name: "link_other_host", Op: "github.link.resolve", Input: `{"link":"https://gitlab.com/kelso-test/widgets"}`, WantError: "invalid_input"},
			{Name: "link_host_in_path", Op: "github.link.resolve", Input: `{"link":"https://example.com/github.com/kelso-test/widgets"}`, WantError: "invalid_input"},
			{Name: "link_user_in_host", Op: "github.link.resolve", Input: `{"link":"https://github.com@example.com/kelso-test/widgets"}`, WantError: "invalid_input"},
			{Name: "link_port", Op: "github.link.resolve", Input: `{"link":"https://github.com:8443/kelso-test/widgets"}`, WantError: "invalid_input"},
			{Name: "link_plain_http", Op: "github.link.resolve", Input: `{"link":"http://github.com/kelso-test/widgets"}`, WantError: "invalid_input"},
			{Name: "link_no_repo", Op: "github.link.resolve", Input: `{"link":"https://github.com/kelso-test"}`, WantError: "invalid_input"},
			{Name: "link_no_owner", Op: "github.link.resolve", Input: `{"link":"https://github.com/orgs/kelso-test/projects/1"}`, WantError: "invalid_input"},
			{Name: "link_dots", Op: "github.link.resolve", Input: `{"link":"https://github.com/kelso-test/widgets/%2E./other/issues/7"}`, WantError: "invalid_input"},
			{Name: "link_dot_name", Op: "github.link.resolve", Input: `{"link":"https://github.com/kelso-test/.."}`, WantError: "target_unresolved"},
			{Name: "collaborator_permission_admin", Op: "github.repo.collaborator.permission", Input: `{` + widgets + `,"username":"kelso-octo"}`},
			{Name: "collaborator_permission_triage", Op: "github.repo.collaborator.permission", Input: `{` + widgets + `,"username":"kelso-other"}`},
			{Name: "collaborator_permission_unknown", Op: "github.repo.collaborator.permission", Input: `{` + widgets + `,"username":"nobody-here"}`, WantError: "not_found"},

			{Name: "issue_list", Op: "github.issue.list", Input: `{` + widgets + `}`},
			{Name: "issue_list_paged", Op: "github.issue.list", Input: `{` + widgets + `,"state":"all","limit":4,"fields":"minimal"}`, Pages: 2},
			{Name: "issue_list_labels", Op: "github.issue.list", Input: `{` + widgets + `,"labels":["bug","p1"]}`},
			{Name: "issue_list_bad_label", Op: "github.issue.list", Input: `{` + widgets + `,"labels":["a,b"]}`, WantError: "invalid_input"},
			{Name: "issue_get", Op: "github.issue.get", Input: `{` + widgets + `,"number":1}`},
			{Name: "issue_get_minimal", Op: "github.issue.get", Input: `{` + widgets + `,"number":1,"fields":"minimal"}`},
			{Name: "issue_get_full", Op: "github.issue.get", Input: `{` + widgets + `,"number":6,"fields":"full"}`},
			{Name: "issue_get_pull", Op: "github.issue.get", Input: `{` + widgets + `,"number":3}`},
			{Name: "issue_get_injection", Op: "github.issue.get", Input: `{` + widgets + `,"number":2}`},
			{Name: "issue_get_not_found", Op: "github.issue.get", Input: `{` + widgets + `,"number":999}`, WantError: "not_found"},
			// Sub-issues (1.9.0): site#20 has three sub-issues, one closed and one in widgets (widgets#6, closed). The
			// policy decided on site only, so widgets#6 is withheld (omitted 1, incomplete withheld): on the one page,
			// and on the second page of the paged listing, whose first page (site#21, site#22) has a next.
			{Name: "sub_issue_list", Op: "github.issue.sub_issue.list", Input: `{"owner":"kelso-test","name":"site","number":20}`},
			{Name: "sub_issue_list_paged", Op: "github.issue.sub_issue.list", Input: `{"owner":"kelso-test","name":"site","number":20,"limit":2,"fields":"minimal"}`, Pages: 2},
			{Name: "sub_issue_list_none", Op: "github.issue.sub_issue.list", Input: `{` + widgets + `,"number":1}`},
			{Name: "sub_issue_list_not_found", Op: "github.issue.sub_issue.list", Input: `{` + widgets + `,"number":999}`, WantError: "not_found"},
			{Name: "issue_get_parent_of", Op: "github.issue.get", Input: `{"owner":"kelso-test","name":"site","number":20}`},
			{Name: "issue_get_child", Op: "github.issue.get", Input: `{` + widgets + `,"number":6,"fields":"minimal"}`},
			// widgets#6's parent is site#20: another repository, so not_found with fixed text (issue_get_child names it).
			{Name: "parent_get_other_repo", Op: "github.issue.parent.get", Input: `{` + widgets + `,"number":6}`, WantError: "not_found"},
			{Name: "parent_get_same_repo", Op: "github.issue.parent.get", Input: `{"owner":"kelso-test","name":"site","number":21,"fields":"minimal"}`},
			{Name: "parent_get_none", Op: "github.issue.parent.get", Input: `{` + widgets + `,"number":1}`, WantError: "not_found"},
			{Name: "issue_get_traversal", Op: "github.issue.get", Input: `{"owner":"..","name":"widgets","number":1}`, WantError: "invalid_input"},
			{Name: "issue_get_slash", Op: "github.issue.get", Input: `{"owner":"kelso-test","name":"widgets/issues","number":1}`, WantError: "invalid_input"},
			{Name: "issue_get_unknown_field", Op: "github.issue.get", Input: `{` + widgets + `,"number":1,"x":1}`, WantError: "invalid_input"},
			{Name: "issue_get_zero", Op: "github.issue.get", Input: `{` + widgets + `,"number":0}`, WantError: "invalid_input"},
			{Name: "issue_get_other_account", Op: "github.issue.get", Input: `{"owner":"kelso-test","name":"site","number":1}`, WantError: "not_found"},

			{Name: "issue_comment_list", Op: "github.issue.comment.list", Input: `{` + widgets + `,"number":1}`},
			{Name: "issue_comment_list_paged", Op: "github.issue.comment.list", Input: `{` + widgets + `,"number":1,"limit":1}`, Pages: 1},
			{Name: "issue_comment_list_not_found", Op: "github.issue.comment.list", Input: `{` + widgets + `,"number":999}`, WantError: "not_found"},

			{Name: "pull_list", Op: "github.pull.list", Input: `{` + widgets + `}`},
			{Name: "pull_list_full", Op: "github.pull.list", Input: `{` + widgets + `,"state":"all","fields":"full"}`},
			{Name: "pull_get", Op: "github.pull.get", Input: `{` + widgets + `,"number":3}`},
			{Name: "pull_get_issue", Op: "github.pull.get", Input: `{` + widgets + `,"number":1}`, WantError: "not_found"},
			// Links between items (1.11.0): #3 closes #1 of widgets and #21 of site (repo and number only).
			{Name: "pull_closing_issue_list", Op: "github.pull.closing_issue.list", Input: `{` + widgets + `,"number":3}`},
			{Name: "pull_closing_issue_list_paged", Op: "github.pull.closing_issue.list", Input: `{` + widgets + `,"number":3,"limit":1}`, Pages: 1},
			{Name: "pull_closing_issue_list_issue", Op: "github.pull.closing_issue.list", Input: `{` + widgets + `,"number":1}`, WantError: "not_found"},

			{Name: "issue_create", Op: "github.issue.create", Input: `{` + widgets + `,"title":"Uploader drops the last chunk","body":"Seen with files over 8 MiB.","labels":["bug"]}`},
			{Name: "issue_create_minimal", Op: "github.issue.create", Input: `{` + widgets + `,"title":"Follow-up"}`},
			{Name: "issue_create_empty_title", Op: "github.issue.create", Input: `{` + widgets + `,"title":""}`, WantError: "invalid_input"},
			{Name: "issue_create_bad_assignee", Op: "github.issue.create", Input: `{` + widgets + `,"title":"x","assignees":["-bad"]}`, WantError: "invalid_input"},

			{Name: "issue_comment_create", Op: "github.issue.comment.create", Input: `{` + widgets + `,"number":1,"body":"Thanks, reproduced on main.\nWorking on a fix."}`},
			{Name: "issue_comment_create_empty", Op: "github.issue.comment.create", Input: `{` + widgets + `,"number":1,"body":""}`, WantError: "invalid_input"},
			{Name: "issue_comment_create_not_found", Op: "github.issue.comment.create", Input: `{` + widgets + `,"number":999,"body":"hello"}`, WantError: "not_found"},

			{Name: "pull_merge_head_moved", Op: "github.pull.merge", Input: `{` + widgets + `,"number":3,"base":"main","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`, WantError: "conflict"},
			{Name: "pull_merge_base_changed", Op: "github.pull.merge", Input: `{` + widgets + `,"number":3,"base":"release","sha":"` + head + `"}`, WantError: "conflict"},
			{Name: "pull_merge_bad_sha", Op: "github.pull.merge", Input: `{` + widgets + `,"number":3,"base":"main","sha":"HEAD"}`, WantError: "invalid_input"},
			{Name: "pull_merge_no_sha", Op: "github.pull.merge", Input: `{` + widgets + `,"number":3,"base":"main"}`, WantError: "invalid_input"},
			{Name: "pull_merge_no_base", Op: "github.pull.merge", Input: `{` + widgets + `,"number":3,"sha":"` + head + `"}`, WantError: "invalid_input"},
			{Name: "pull_merge_mixed_case", Op: "github.pull.merge", Input: `{"owner":"Kelso-Test","name":"widgets","number":3,"base":"main","sha":"` + head + `"}`, WantError: "invalid_input"},
			{Name: "pull_merge", Op: "github.pull.merge", Input: `{` + widgets + `,"number":3,"base":"main","sha":"` + head + `","merge_method":"squash","commit_title":"Add retry to the uploader (#3)"}`},
			{Name: "pull_merge_again", Op: "github.pull.merge", Input: `{` + widgets + `,"number":3,"base":"main","sha":"` + head + `"}`},

			// Reviews and notifications
			{Name: "pull_review_list", Op: "github.pull.review.list", Input: `{` + widgets + `,"number":3,"fields":"full"}`},
			{Name: "pull_review_list_not_found", Op: "github.pull.review.list", Input: `{` + widgets + `,"number":1}`, WantError: "not_found"},
			{Name: "notification_list", Op: "github.notification.list", Input: `{}`},
			{Name: "notification_list_all", Op: "github.notification.list", Input: `{"all":true,"fields":"full"}`},
			{Name: "notification_list_participating", Op: "github.notification.list", Input: `{"all":true,"participating":true,"since":"2026-01-15T09:30:00Z","limit":1}`, Pages: 1},
			{Name: "notification_list_bad_since", Op: "github.notification.list", Input: `{"since":"yesterday"}`, WantError: "invalid_input"},

			// Long reads
			{Name: "repo_activity_list", Op: "github.repo.activity.list", Input: `{"owner":"kelso-test","name":"site","since":"2026-01-01T00:00:00Z"}`},
			{Name: "repo_activity_list_paged", Op: "github.repo.activity.list", Input: `{"owner":"kelso-test","name":"site","since":"2026-01-01T00:00:00Z","limit":3}`, Pages: 3},
			{Name: "repo_activity_list_no_start", Op: "github.repo.activity.list", Input: `{"owner":"kelso-test","name":"site"}`, WantError: "invalid_input"},
			{Name: "repo_activity_list_not_found", Op: "github.repo.activity.list", Input: `{"owner":"kelso-test","name":"nope","since":"2026-01-01T00:00:00Z"}`, WantError: "not_found"},

			// Common writes
			{Name: "issue_close", Op: "github.issue.close", Input: `{` + widgets + `,"number":1,"reason":"not_planned"}`},
			{Name: "issue_close_again", Op: "github.issue.close", Input: `{` + widgets + `,"number":6}`},
			{Name: "issue_close_pull", Op: "github.issue.close", Input: `{` + widgets + `,"number":3}`},
			{Name: "issue_reopen", Op: "github.issue.reopen", Input: `{` + widgets + `,"number":6}`},
			{Name: "issue_close_bad_reason", Op: "github.issue.close", Input: `{` + widgets + `,"number":1,"reason":"duplicate"}`, WantError: "invalid_input"},
			{Name: "issue_label_add", Op: "github.issue.label.add", Input: `{` + widgets + `,"number":1,"labels":["P1","needs triage"]}`},
			{Name: "issue_label_add_control", Op: "github.issue.label.add", Input: `{` + widgets + `,"number":1,"labels":["ok\nAssignees: root"]}`, WantError: "invalid_input"},
			{Name: "issue_label_remove", Op: "github.issue.label.remove", Input: `{` + widgets + `,"number":1,"label":"Bug"}`},
			{Name: "issue_label_remove_missing", Op: "github.issue.label.remove", Input: `{` + widgets + `,"number":1,"label":"wontfix"}`, WantError: "not_found"},
			{Name: "issue_label_remove_slash", Op: "github.issue.label.remove", Input: `{` + widgets + `,"number":1,"label":"area/api"}`, WantError: "invalid_input"},
			{Name: "issue_label_remove_escape", Op: "github.issue.label.remove", Input: `{` + widgets + `,"number":1,"label":"50%2F50"}`, WantError: "invalid_input"},
			{Name: "issue_label_remove_dots", Op: "github.issue.label.remove", Input: `{` + widgets + `,"number":1,"label":".."}`, WantError: "invalid_input"},
			{Name: "issue_label_add_slash", Op: "github.issue.label.add", Input: `{` + widgets + `,"number":1,"labels":["area/api"]}`},
			{Name: "issue_assignee_add", Op: "github.issue.assignee.add", Input: `{` + widgets + `,"number":2,"assignees":["kelso-octo","kelso-other"]}`},
			{Name: "issue_assignee_remove", Op: "github.issue.assignee.remove", Input: `{` + widgets + `,"number":2,"assignees":["kelso-octo"]}`},
			{Name: "issue_assignee_remove_none", Op: "github.issue.assignee.remove", Input: `{` + widgets + `,"number":2,"assignees":["kelso-octo"]}`},
			{Name: "issue_assignee_mixed_case", Op: "github.issue.assignee.add", Input: `{` + widgets + `,"number":2,"assignees":["Kelso-Octo"]}`, WantError: "invalid_input"},
			{Name: "issue_reaction_create", Op: "github.issue.reaction.create", Input: `{` + widgets + `,"number":1,"content":"+1"}`},
			{Name: "issue_reaction_create_again", Op: "github.issue.reaction.create", Input: `{` + widgets + `,"number":1,"content":"+1"}`},
			{Name: "issue_reaction_create_bad", Op: "github.issue.reaction.create", Input: `{` + widgets + `,"number":1,"content":"party"}`, WantError: "invalid_input"},
			{Name: "comment_reaction_create", Op: "github.issue.comment.reaction.create", Input: `{` + widgets + `,"comment_id":8810001,"content":"heart"}`},
			{Name: "comment_reaction_create_not_found", Op: "github.issue.comment.reaction.create", Input: `{` + widgets + `,"comment_id":1,"content":"heart"}`, WantError: "not_found"},

			// Search, CI state, reviews
			{Name: "search_issues_involves", Op: "github.search.issues", Input: `{"involvement":"involves"}`},
			{Name: "search_issues_review_requested", Op: "github.search.issues", Input: `{"involvement":"review-requested","type":"pr","state":"open","fields":"full"}`},
			{Name: "search_issues_author", Op: "github.search.issues", Input: `{"involvement":"author","type":"issue","since":"2026-01-15T09:30:00Z"}`},
			{Name: "search_issues_assignee_closed", Op: "github.search.issues", Input: `{"involvement":"assignee","state":"closed"}`},
			{Name: "search_issues_paged", Op: "github.search.issues", Input: `{"involvement":"involves","limit":2,"fields":"minimal"}`, Pages: 2},
			{Name: "search_issues_no_involvement", Op: "github.search.issues", Input: `{}`, WantError: "invalid_input"},
			{Name: "search_issues_other_involvement", Op: "github.search.issues", Input: `{"involvement":"involves:someone"}`, WantError: "invalid_input"},
			{Name: "search_issues_free_query", Op: "github.search.issues", Input: `{"involvement":"involves","q":"repo:other/repo"}`, WantError: "invalid_input"},
			{Name: "search_issues_per_page_capped", Op: "github.search.issues", Input: `{"involvement":"involves","limit":500}`},
			{Name: "search_issues_bad_since", Op: "github.search.issues", Input: `{"involvement":"involves","since":"2026-01-15 repo:x"}`, WantError: "invalid_input"},
			{Name: "pull_checks_get", Op: "github.pull.checks.get", Input: `{` + widgets + `,"number":3,"fields":"full"}`},
			{Name: "pull_checks_get_pending", Op: "github.pull.checks.get", Input: `{"owner":"kelso-test","name":"site","number":2}`},
			{Name: "pull_checks_get_issue", Op: "github.pull.checks.get", Input: `{` + widgets + `,"number":1}`, WantError: "not_found"},
			{Name: "pull_get_ci", Op: "github.pull.get", Input: `{` + widgets + `,"number":3,"ci":true}`},
			{Name: "pull_approve", Op: "github.pull.approve", Input: `{"owner":"kelso-test","name":"site","number":2,"commit_id":"` + siteHead + `","body":"Looks good."}`},
			{Name: "pull_approve_own", Op: "github.pull.approve", Input: `{` + widgets + `,"number":3,"commit_id":"` + head + `"}`, WantError: "invalid_input"},
			{Name: "pull_approve_head_moved", Op: "github.pull.approve", Input: `{"owner":"kelso-test","name":"site","number":2,"commit_id":"` + head + `"}`, WantError: "conflict"},
			{Name: "pull_approve_no_commit", Op: "github.pull.approve", Input: `{"owner":"kelso-test","name":"site","number":2}`, WantError: "invalid_input"},
			{Name: "pull_approve_event", Op: "github.pull.approve", Input: `{"owner":"kelso-test","name":"site","number":2,"commit_id":"` + siteHead + `","event":"COMMENT"}`, WantError: "invalid_input"},
			{Name: "pull_review_create_request_changes", Op: "github.pull.review.create", Input: `{"owner":"kelso-test","name":"site","number":2,"event":"REQUEST_CHANGES","commit_id":"` + siteHead + `","body":"Please keep the old stylesheet as a fallback."}`},
			{Name: "pull_review_create_comment", Op: "github.pull.review.create", Input: `{` + widgets + `,"number":3,"event":"COMMENT","commit_id":"` + head + `","body":"Ready once CI passes."}`},
			{Name: "pull_review_create_own_request_changes", Op: "github.pull.review.create", Input: `{` + widgets + `,"number":3,"event":"REQUEST_CHANGES","commit_id":"` + head + `","body":"x"}`, WantError: "invalid_input"},
			{Name: "pull_review_create_approve", Op: "github.pull.review.create", Input: `{"owner":"kelso-test","name":"site","number":2,"event":"APPROVE","commit_id":"` + siteHead + `","body":"ok"}`, WantError: "invalid_input"},
			{Name: "pull_review_create_head_moved", Op: "github.pull.review.create", Input: `{"owner":"kelso-test","name":"site","number":2,"event":"COMMENT","commit_id":"` + head + `","body":"x"}`, WantError: "conflict"},
			{Name: "pull_review_create_no_body", Op: "github.pull.review.create", Input: `{"owner":"kelso-test","name":"site","number":2,"event":"COMMENT","commit_id":"` + siteHead + `"}`, WantError: "invalid_input"},
			{Name: "pull_review_create_bad_event", Op: "github.pull.review.create", Input: `{"owner":"kelso-test","name":"site","number":2,"event":"DISMISS","commit_id":"` + siteHead + `","body":"x"}`, WantError: "invalid_input"},
			{Name: "pull_review_create_no_commit", Op: "github.pull.review.create", Input: `{"owner":"kelso-test","name":"site","number":2,"event":"COMMENT","body":"x"}`, WantError: "invalid_input"},

			{Name: "repo_delete_forbidden", Op: "github.repo.delete", Input: `{"owner":"kelso-test","name":"site"}`, WantError: "source_forbidden"},
			// A repository GitHub doesn't show this credential has no id to resolve: the call is refused before the
			// policy decision (repo_id), so a new call never reaches the delete. AlreadyGone is a retry's answer.
			{Name: "repo_delete_already_gone", Op: "github.repo.delete", Input: `{"owner":"kelso-test","name":"nope"}`, WantError: "target_unresolved"},
			{Name: "repo_get_dot_github", Op: "github.repo.get", Input: `{"owner":"kelso-test","name":".github"}`, WantError: "not_found"},

			// Uploads (a release asset, a repository file).
			{Name: "release_asset_upload", Op: "github.release.asset.upload", Input: `{` + widgets + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},"release":"6600001"}`},
			{Name: "release_asset_upload_png", Op: "github.release.asset.upload", Input: `{` + widgets + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},"release":"6600001","asset_name":"logo.png","label":"Logo"}`,
				Stage: &conformance.StagedFile{Name: "logo.png", Type: "image/png", Content: []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")}},
			{Name: "release_asset_upload_same_name", Op: "github.release.asset.upload", Input: `{` + widgets + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},"release":"6600001"}`, WantError: "invalid_input"},
			{Name: "release_asset_upload_unknown_release", Op: "github.release.asset.upload", Input: `{` + widgets + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},"release":"1"}`, WantError: "not_found"},
			{Name: "release_asset_upload_bad_release", Op: "github.release.asset.upload", Input: `{` + widgets + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},"release":"v1.0"}`, WantError: "invalid_input"},
			{Name: "file_put", Op: "github.file.put", Input: `{` + widgets + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},"path":"docs/reports/nightly.txt","message":"Add the nightly report"}`},
			{Name: "file_put_branch", Op: "github.file.put", Input: `{` + widgets + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},"path":"docs/guide.md","branch":"release/1.0","message":"Update the guide","sha":"` + sealedGuide("docs/guide.md", fakes.GitHubReleaseGuide) + `"}`},
			{Name: "file_put_plain_sha", Op: "github.file.put", Input: `{` + widgets + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},"path":"docs/guide.md","branch":"release/1.0","message":"Update the guide","sha":"` + fakes.GitBlobID(fakes.GitHubReleaseGuide) + `"}`, WantError: "conflict"},
			{Name: "file_put_sha_of_other_path", Op: "github.file.put", Input: `{` + widgets + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},"path":"docs/guide.md","branch":"release/1.0","message":"Update the guide","sha":"` + sealedGuide("README.md", fakes.GitHubReleaseGuide) + `"}`, WantError: "conflict"},
			{Name: "file_put_exists", Op: "github.file.put", Input: `{` + widgets + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},"path":"README.md","message":"Replace the readme"}`, WantError: "invalid_input"},
			{Name: "file_put_dots", Op: "github.file.put", Input: `{` + widgets + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},"path":"docs/../README.md","message":"x"}`, WantError: "target_unresolved"},
			{Name: "file_put_no_message", Op: "github.file.put", Input: `{` + widgets + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},"path":"x.txt"}`, WantError: "invalid_input"},

			// Field updates (1.13.0), last: they change widgets#1, which the cases above read. Only fields that differ are sent;
			// null clears; if_updated_at, required, is the precondition, checked after "nothing differs" so a retry of an
			// update that went through succeeds; a milestone is named by its title (github.milestone.get).
			{Name: "issue_update", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"title":"Crash on start with an empty config","labels":["bug","p1"],"milestone":2,"assignees":["kelso-octo"]},"if_updated_at":"2026-01-15T09:30:00Z"}`},
			{Name: "issue_update_unchanged", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"title":"Crash on start with an empty config","labels":["P1","Bug"],"milestone":2},"if_updated_at":"2026-01-15T09:30:00Z"}`},
			// A retry after the update went through (the issue's update time moved on): nothing differs, so it succeeds.
			{Name: "issue_update_retry", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"title":"Crash on start with an empty config","milestone":2},"if_updated_at":"2026-01-14T09:30:00Z"}`},
			{Name: "issue_update_clear", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"body":null,"labels":null,"milestone":null,"assignees":[]},"if_updated_at":"2026-01-15T09:30:00Z"}`},
			{Name: "issue_update_reopen", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"state":"open","state_reason":"reopened"},"if_updated_at":"2026-01-15T09:30:00.000Z"}`},
			{Name: "issue_update_duplicate", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"state":"closed","state_reason":"duplicate","duplicate_issue_id":8800006},"if_updated_at":"2026-01-15T09:30:00Z"}`},
			// The preview refuses a new assignee GitHub can't assign (github.assignee.get), naming the field: a login
			// without access to the repository, or one that names no user.
			{Name: "issue_update_unassignable", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"assignees":["kelso-nobody"]},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input"},
			{Name: "issue_update_unknown_assignee", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"assignees":["no-such-user-xyz"]},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input"},
			// Past the preview's read budget the assignee isn't checked: GitHub ignores a login it can't assign, and
			// the field is reported in not_applied, not as changed.
			{Name: "issue_update_not_applied", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"assignees":["kelso-other"]},"if_updated_at":"2026-01-15T09:30:00Z"}`, Reads: 2},
			{Name: "issue_update_reason_mismatch", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"state":"open","state_reason":"completed"},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input"},
			{Name: "issue_update_conflict", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"title":"x"},"if_updated_at":"2026-01-14T09:30:00Z"}`, WantError: "conflict"},
			{Name: "issue_update_no_if_updated_at", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"title":"x"}}`, WantError: "invalid_input"},
			{Name: "issue_update_no_fields", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input"},
			{Name: "issue_update_clear_title", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"title":null},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input"},
			{Name: "issue_update_reason_alone", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"state_reason":"completed"},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input"},
			{Name: "issue_update_unknown_field", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"type":"Bug"},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input"},
			{Name: "issue_update_bad_milestone", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"milestone":99},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input"},
			// The run as approved (RunOnly, no preview gate): what the preview refuses, Run refuses too, nothing written.
			{Name: "issue_update_bad_milestone_run", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"title":"x","milestone":99},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input", RunOnly: true},
			{Name: "issue_update_unassignable_run", Op: "github.issue.update", Input: `{` + widgets + `,"number":1,"fields":{"title":"x","assignees":["kelso-nobody"]},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input", RunOnly: true},
			// Without push access GitHub would drop labels silently: refused before anything is sent.
			{Name: "issue_update_no_push", Op: "github.issue.update", Input: `{"owner":"kelso-test","name":"site","number":2,"fields":{"labels":["perf"]},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input"},
			{Name: "issue_update_not_found", Op: "github.issue.update", Input: `{` + widgets + `,"number":999,"fields":{"title":"x"},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "not_found"},
			{Name: "milestone_get", Op: "github.milestone.get", Input: `{` + widgets + `,"number":2}`},
			{Name: "milestone_get_not_found", Op: "github.milestone.get", Input: `{` + widgets + `,"number":99}`, WantError: "not_found"},
			{Name: "assignee_get", Op: "github.assignee.get", Input: `{` + widgets + `,"login":"kelso-octo"}`},
			{Name: "assignee_get_not_found", Op: "github.assignee.get", Input: `{` + widgets + `,"login":"kelso-nobody"}`, WantError: "not_found"},
		}...),
		Aliases: map[string]map[string][]string{
			"owner": {"kelso-test": {"Kelso-Test", "KELSO-TEST"}},
			"name":  {"widgets": {"Widgets", "WIDGETS"}, ".github": {".GitHub"}},
			"repo":  {"kelso-test/widgets": {"Kelso-Test/Widgets", "kelso-test/WIDGETS"}},
			// The writes' implied repo_id, resolved by a declared read of github.repo.get against the fake.
			"repo_id":   {"7710001": {"kelso-test/widgets", "Kelso-Test/Widgets"}},
			"label":     {"needs triage": {"Needs Triage", "NEEDS TRIAGE"}},
			"labels":    {"needs triage": {"Needs Triage", "NEEDS TRIAGE"}},
			"assignees": {"kelso-octo": {"Kelso-Octo"}},
		},
	})
}
