package linear_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/linear"
	"viakelso.com/kelso/pkg/manifest"
)

// loadManifest decodes the first-party manifest the gateway and the broker load (unknown fields are an error).
func loadManifest(t testing.TB) manifest.Manifest {
	t.Helper()
	mf, err := manifests.Get(linear.ID, linear.Major)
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

// backend starts the fakes with a Linear credential of the given auth variant.
func backend(token, variant string) func(t testing.TB) *conformance.Backend {
	return func(t testing.TB) *conformance.Backend {
		env := fakes.Start(t)
		return &conformance.Backend{Client: env.Client(), Credential: token, Variant: variant}
	}
}

// Fixture ids the cases use.
var (
	engDone    = fakes.LinearStateEngDone
	opsDone    = fakes.LinearStateOpsDone
	bob        = fakes.LinearBob
	labelBug   = fakes.LinearLabelBug
	labelFeat  = fakes.LinearLabelFeature
	commentOn1 = fakes.LinearCommentEng1a
	commentOn2 = fakes.LinearCommentEng2
)

// stage is an upload op's file field.
const stage = `"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}`

func q(s string) string { return `"` + s + `"` }

// TestConformance runs the conformance kit (09 Conformance kit) against the Linear fake: manifest lint, the Go ops
// against the manifest, golden cases for every op (testdata/linear), read safety, secrets and targets. The cases
// run in order against one fake, so the writes build on each other.
//
// Reads and writes: requests, projections, previews (the cases), "an issue or comment of another team is
// refused before writing" (state_update_other_team, reaction_comment_other_issue) and "input in the canonical
// spelling only" (the lower-case cases).
func TestConformance(t *testing.T) {
	conformance.Run(t, conformance.Suite{
		Connector: linear.Connector(),
		Manifest:  loadManifest(t),
		Backend:   backend(fakes.LinearToken, ""),
		Cases: []conformance.Case{
			{Name: "team_list", Op: "linear.team.list", Input: `{}`},
			{Name: "team_list_paged", Op: "linear.team.list", Input: `{"limit":1,"fields":"minimal"}`, Pages: 1},
			{Name: "state_list", Op: "linear.state.list", Input: `{"team":"ENG"}`},
			{Name: "state_list_full", Op: "linear.state.list", Input: `{"team":"OPS","fields":"full"}`},
			{Name: "state_list_lower", Op: "linear.state.list", Input: `{"team":"eng"}`, WantError: "invalid_input"},
			{Name: "label_list", Op: "linear.label.list", Input: `{"team":"ENG"}`},
			{Name: "user_list", Op: "linear.user.list", Input: `{}`},
			{Name: "user_list_minimal", Op: "linear.user.list", Input: `{"fields":"minimal","limit":2}`, Pages: 1},

			{Name: "issue_list", Op: "linear.issue.list", Input: `{"team":"ENG"}`},
			{Name: "issue_list_full", Op: "linear.issue.list", Input: `{"team":"ENG","fields":"full"}`},
			{Name: "issue_list_paged", Op: "linear.issue.list", Input: `{"team":"ENG","limit":2,"fields":"minimal"}`, Pages: 1},
			{Name: "issue_list_filtered", Op: "linear.issue.list", Input: `{"team":"ENG","states":["unstarted","started"],"assignee":` + q(fakes.LinearAlice) + `}`},
			{Name: "issue_list_label", Op: "linear.issue.list", Input: `{"team":"ENG","label":` + q(labelFeat) + `}`},
			{Name: "issue_list_bad_state", Op: "linear.issue.list", Input: `{"team":"ENG","states":["done"]}`, WantError: "invalid_input"},
			{Name: "issue_list_no_team", Op: "linear.issue.list", Input: `{}`, WantError: "invalid_input"},
			{Name: "issue_get", Op: "linear.issue.get", Input: `{"issue":"ENG-1"}`},
			// Uploads: the file step needs a file runtime (download_test.go); here the metadata step and the
			// refusals before any file step.
			{Name: "issue_uploads", Op: "linear.issue.uploads", Input: `{"issue":"ENG-1"}`},
			{Name: "issue_uploads_not_found", Op: "linear.issue.uploads", Input: `{"issue":"ENG-999"}`, WantError: "not_found"},
			{Name: "upload_download_not_on_issue", Op: "linear.upload.download", Input: `{"issue":"ENG-1","url":"https://uploads.linear.app/` + fakes.LinearOrgID + `/00000000-0000-4000-8009-000000000001/a.png","deliver":"handle"}`, WantError: "file_not_in_target"},
			{Name: "upload_download_other_host", Op: "linear.upload.download", Input: `{"issue":"ENG-1","url":"https://uploads.linear.app.evil.example/` + fakes.LinearOrgID + `/00000000-0000-4000-8009-000000000001/a.png"}`, WantError: "invalid_input"},
			{Name: "issue_get_full", Op: "linear.issue.get", Input: `{"issue":"ENG-3","fields":"full"}`},
			{Name: "issue_get_minimal", Op: "linear.issue.get", Input: `{"issue":"OPS-1","fields":"minimal"}`},
			{Name: "issue_get_injection", Op: "linear.issue.get", Input: `{"issue":"ENG-2"}`},
			{Name: "issue_get_not_found", Op: "linear.issue.get", Input: `{"issue":"ENG-99"}`, WantError: "not_found"},
			{Name: "issue_get_lower", Op: "linear.issue.get", Input: `{"issue":"eng-1"}`, WantError: "invalid_input"},
			{Name: "issue_get_uuid", Op: "linear.issue.get", Input: `{"issue":` + q(fakes.LinearIssueEng1) + `}`, WantError: "invalid_input"},

			// Sub-issues (1.9.0): ENG-2 and ENG-3 are ENG-1's; OPS-1 is ENG-3's (another team: withheld).
			{Name: "children_list", Op: "linear.issue.children.list", Input: `{"issue":"ENG-1"}`},
			{Name: "children_list_paged", Op: "linear.issue.children.list", Input: `{"issue":"ENG-1","limit":1,"fields":"minimal"}`, Pages: 1},
			{Name: "children_list_other_team", Op: "linear.issue.children.list", Input: `{"issue":"ENG-3"}`},
			{Name: "children_list_none", Op: "linear.issue.children.list", Input: `{"issue":"ENG-2","fields":"full"}`},
			{Name: "children_list_not_found", Op: "linear.issue.children.list", Input: `{"issue":"ENG-99"}`, WantError: "not_found"},
			{Name: "children_list_lower", Op: "linear.issue.children.list", Input: `{"issue":"eng-1"}`, WantError: "invalid_input"},
			// Attachments (1.10.0): ENG-1 has a pull request (an integration's, no creator) and a document by Bob.
			{Name: "attachment_list", Op: "linear.issue.attachment.list", Input: `{"issue":"ENG-1","fields":"full"}`},
			{Name: "attachment_list_paged", Op: "linear.issue.attachment.list", Input: `{"issue":"ENG-1","limit":1}`, Pages: 1},
			{Name: "attachment_list_none", Op: "linear.issue.attachment.list", Input: `{"issue":"ENG-3"}`},
			{Name: "attachment_list_not_found", Op: "linear.issue.attachment.list", Input: `{"issue":"ENG-99"}`, WantError: "not_found"},

			{Name: "comment_list_issue", Op: "linear.comment.list", Input: `{"issue":"ENG-1"}`},
			{Name: "comment_list_team", Op: "linear.comment.list", Input: `{"team":"ENG"}`},
			{Name: "comment_list_both", Op: "linear.comment.list", Input: `{"issue":"ENG-1","team":"ENG"}`, WantError: "invalid_input"},
			{Name: "comment_list_neither", Op: "linear.comment.list", Input: `{}`, WantError: "invalid_input"},
			{Name: "comment_get", Op: "linear.comment.get", Input: `{"issue":"ENG-1","comment":` + q(commentOn1) + `}`},
			{Name: "comment_get_other_issue", Op: "linear.comment.get", Input: `{"issue":"ENG-1","comment":` + q(commentOn2) + `}`, WantError: "not_found"},
			{Name: "comment_list_not_found", Op: "linear.comment.list", Input: `{"issue":"OPS-9"}`, WantError: "not_found"},

			{Name: "viewer_get", Op: "linear.viewer.get", Input: `{}`},
			{Name: "viewer_get_full", Op: "linear.viewer.get", Input: `{"fields":"full"}`},
			{Name: "viewer_get_minimal", Op: "linear.viewer.get", Input: `{"fields":"minimal"}`},
			{Name: "notification_list", Op: "linear.notification.list", Input: `{}`},
			{Name: "notification_list_full", Op: "linear.notification.list", Input: `{"archived":true,"fields":"full"}`},
			{Name: "notification_list_paged", Op: "linear.notification.list", Input: `{"limit":2,"fields":"minimal"}`, Pages: 1},
			{Name: "notification_list_unknown", Op: "linear.notification.list", Input: `{"unread":true}`, WantError: "invalid_input"},

			{Name: "comment_create", Op: "linear.comment.create", Input: `{"issue":"ENG-1","body":"Fixed in the next release.\n@bob please verify."}`},
			{Name: "comment_create_empty", Op: "linear.comment.create", Input: `{"issue":"ENG-1","body":" "}`, WantError: "invalid_input"},
			{Name: "comment_create_not_found", Op: "linear.comment.create", Input: `{"issue":"ENG-99","body":"hello"}`, WantError: "not_found"},

			{Name: "state_update", Op: "linear.issue.state.update", Input: `{"issue":"ENG-1","state":` + q(engDone) + `}`},
			{Name: "state_update_other_team", Op: "linear.issue.state.update", Input: `{"issue":"ENG-1","state":` + q(opsDone) + `}`, WantError: "not_found"},
			{Name: "state_update_bad_state", Op: "linear.issue.state.update", Input: `{"issue":"ENG-1","state":"Done"}`, WantError: "invalid_input"},

			{Name: "assignee_update", Op: "linear.issue.assignee.update", Input: `{"issue":"ENG-2","assignee":` + q(bob) + `}`},
			{Name: "assignee_unassign", Op: "linear.issue.assignee.update", Input: `{"issue":"ENG-1","unassign":true}`},
			{Name: "assignee_both", Op: "linear.issue.assignee.update", Input: `{"issue":"ENG-1","assignee":` + q(bob) + `,"unassign":true}`, WantError: "invalid_input"},
			{Name: "assignee_neither", Op: "linear.issue.assignee.update", Input: `{"issue":"ENG-1"}`, WantError: "invalid_input"},

			{Name: "labels_update", Op: "linear.issue.labels.update", Input: `{"issue":"ENG-1","add":[` + q(labelFeat) + `,` + q(fakes.LinearLabelUrgent) + `],"remove":[` + q(labelBug) + `]}`},
			{Name: "labels_update_other_team", Op: "linear.issue.labels.update", Input: `{"issue":"ENG-1","add":[` + q(fakes.LinearLabelOps) + `]}`, WantError: "not_found"},
			{Name: "labels_update_empty", Op: "linear.issue.labels.update", Input: `{"issue":"ENG-1"}`, WantError: "invalid_input"},
			{Name: "labels_update_both", Op: "linear.issue.labels.update", Input: `{"issue":"ENG-1","add":[` + q(labelBug) + `],"remove":[` + q(labelBug) + `]}`, WantError: "invalid_input"},

			// A staged file attached to an issue, or posted in a comment (an image inline).
			{Name: "file_upload", Op: "linear.file.upload", Input: `{"issue":"ENG-1",` + stage + `}`},
			{Name: "file_upload_titled", Op: "linear.file.upload", Input: `{"issue":"ENG-1","title":"Nightly report",` + stage + `}`},
			{Name: "file_upload_comment_image", Op: "linear.file.upload", Input: `{"issue":"ENG-2","comment":"The screen after the crash.",` + stage + `}`,
				Stage: &conformance.StagedFile{Name: "crash [1].png", Type: "image/png", Content: []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")}},
			{Name: "file_upload_not_found", Op: "linear.file.upload", Input: `{"issue":"ENG-99",` + stage + `}`, WantError: "not_found"},
			{Name: "file_upload_no_file", Op: "linear.file.upload", Input: `{"issue":"ENG-1"}`, WantError: "invalid_input"},

			{Name: "reaction_issue", Op: "linear.reaction.create", Input: `{"issue":"ENG-1","emoji":"+1"}`},
			{Name: "reaction_comment", Op: "linear.reaction.create", Input: `{"issue":"ENG-1","comment":` + q(commentOn1) + `,"emoji":"eyes"}`},
			{Name: "reaction_comment_other_issue", Op: "linear.reaction.create", Input: `{"issue":"ENG-1","comment":` + q(commentOn2) + `,"emoji":"eyes"}`, WantError: "not_found"},
			{Name: "reaction_bad_emoji", Op: "linear.reaction.create", Input: `{"issue":"ENG-1","emoji":":tada:"}`, WantError: "invalid_input"},

			// Field updates, last (on ENG-3): only fields that differ are sent; null clears; if_updated_at, required, is
			// checked after "nothing differs", so a retry of an update that went through succeeds; the state, assignee
			// and labels are named from their lists.
			{Name: "issue_update", Op: "linear.issue.update", Input: `{"issue":"ENG-3","fields":{"title":"Retry on 503 and 429","dueDate":"2026-12-24","stateId":` + q(fakes.LinearStateEngProgress) + `,"assigneeId":` + q(fakes.LinearAlice) + `,"priority":1,"labelIds":[` + q(labelBug) + `]},"if_updated_at":"2026-01-12T09:30:00Z"}`},
			{Name: "issue_update_unchanged", Op: "linear.issue.update", Input: `{"issue":"ENG-3","fields":{"title":"Retry on 503 and 429","dueDate":"2026-12-24","priority":1,"labelIds":[` + q(labelBug) + `]},"if_updated_at":"2026-01-15T09:30:00Z"}`},
			{Name: "issue_update_retry", Op: "linear.issue.update", Input: `{"issue":"ENG-3","fields":{"title":"Retry on 503 and 429","stateId":` + q(fakes.LinearStateEngProgress) + `},"if_updated_at":"2026-01-12T09:30:00Z"}`},
			{Name: "issue_update_clear", Op: "linear.issue.update", Input: `{"issue":"ENG-3","fields":{"description":null,"dueDate":null,"assigneeId":null,"labelIds":null},"if_updated_at":"2026-01-15T09:30:00Z"}`},
			{Name: "issue_update_conflict", Op: "linear.issue.update", Input: `{"issue":"ENG-3","fields":{"priority":2},"if_updated_at":"2020-01-01T00:00:00Z"}`, WantError: "conflict"},
			// With no declared read left after the issue, the state, assignee and labels aren't named: shown by id,
			// marked. The issue changed since if_updated_at, so Run sends nothing.
			{Name: "issue_update_name_not_read", Op: "linear.issue.update", Input: `{"issue":"ENG-3","fields":{"stateId":` + q(fakes.LinearStateEngProgress) + `,"assigneeId":` + q(fakes.LinearAlice) + `,"labelIds":[` + q(labelBug) + `]},"if_updated_at":"2020-01-01T00:00:00Z"}`, Reads: 1, WantError: "conflict"},
			{Name: "issue_update_no_if_updated_at", Op: "linear.issue.update", Input: `{"issue":"ENG-3","fields":{"priority":2}}`, WantError: "invalid_input"},
			{Name: "issue_update_other_team_state", Op: "linear.issue.update", Input: `{"issue":"ENG-3","fields":{"stateId":` + q(opsDone) + `},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input"},
			// The run as approved (RunOnly, no preview gate): what the preview refuses, Run refuses too, nothing written.
			{Name: "issue_update_other_team_state_run", Op: "linear.issue.update", Input: `{"issue":"ENG-3","fields":{"title":"x","stateId":` + q(opsDone) + `},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input", RunOnly: true},
			{Name: "issue_update_estimate", Op: "linear.issue.update", Input: `{"issue":"ENG-3","fields":{"estimate":3},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input"},
			{Name: "issue_update_clear_title", Op: "linear.issue.update", Input: `{"issue":"ENG-3","fields":{"title":null},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input"},
			{Name: "issue_update_bad_priority", Op: "linear.issue.update", Input: `{"issue":"ENG-3","fields":{"priority":7},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input"},
			{Name: "issue_update_no_fields", Op: "linear.issue.update", Input: `{"issue":"ENG-3","fields":{},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input"},
			{Name: "issue_update_team", Op: "linear.issue.update", Input: `{"issue":"ENG-3","fields":{"teamId":` + q(fakes.LinearTeamOps) + `},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "invalid_input"},
			{Name: "issue_update_not_found", Op: "linear.issue.update", Input: `{"issue":"ENG-99","fields":{"title":"x"},"if_updated_at":"2026-01-15T09:30:00Z"}`, WantError: "not_found"},

			// New issues (1.14.0), last: the team's id is read by its key, the labels and the assignee are named.
			{Name: "team_get", Op: "linear.team.get", Input: `{"team":"ENG"}`},
			{Name: "team_get_not_found", Op: "linear.team.get", Input: `{"team":"NOPE"}`, WantError: "not_found"},
			{Name: "issue_create", Op: "linear.issue.create", Input: `{"team":"ENG","title":"Uploader stalls at 99%","description":"Seen twice today.\n\n@bob please look.","labels":[` + q(labelBug) + `,` + q(fakes.LinearLabelUrgent) + `],"assignee":` + q(bob) + `}`},
			{Name: "issue_create_minimal", Op: "linear.issue.create", Input: `{"team":"OPS","title":"Renew the certificate"}`},
			{Name: "issue_create_other_team_label", Op: "linear.issue.create", Input: `{"team":"ENG","title":"x","labels":[` + q(fakes.LinearLabelOps) + `]}`, WantError: "invalid_input"},
			{Name: "issue_create_other_team_label_run", Op: "linear.issue.create", Input: `{"team":"ENG","title":"x","labels":[` + q(fakes.LinearLabelOps) + `]}`, WantError: "invalid_input", RunOnly: true},
			{Name: "issue_create_unknown_assignee", Op: "linear.issue.create", Input: `{"team":"ENG","title":"x","assignee":` + q(engDone) + `}`, WantError: "invalid_input"},
			{Name: "issue_create_blank_title", Op: "linear.issue.create", Input: `{"team":"ENG","title":" "}`, WantError: "invalid_input"},
			{Name: "issue_create_lower_team", Op: "linear.issue.create", Input: `{"team":"eng","title":"x"}`, WantError: "invalid_input"},
			{Name: "issue_create_not_found", Op: "linear.issue.create", Input: `{"team":"NOPE","title":"x"}`, WantError: "not_found"},
		},
		Aliases: map[string]map[string][]string{
			"team":  {"ENG": {"eng", "Eng"}},
			"issue": {"ENG-1": {"eng-1", "Eng-1"}},
			"state": {engDone: {upper(engDone)}},
		},
	})
}

func upper(s string) string { return string(bytes.ToUpper([]byte(s))) }
