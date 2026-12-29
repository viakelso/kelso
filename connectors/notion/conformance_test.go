package notion_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/pkg/manifest"
)

// loadManifest decodes the first-party manifest the gateway and the broker load (unknown fields are an error).
func loadManifest(t testing.TB) manifest.Manifest {
	t.Helper()
	mf, err := manifests.Get(notion.ID, notion.Major)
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

// backend starts the fakes with a Notion integration token.
func backend(token string) func(t testing.TB) *conformance.Backend {
	return func(t testing.TB) *conformance.Backend {
		env := fakes.Start(t)
		return &conformance.Backend{Client: env.Client(), Credential: token}
	}
}

func q(s string) string { return `"` + s + `"` }

// errClass returns the class of a *kit.Error, or the code of a *kit.CallError.
func errClass(err error) string {
	var se *kit.Error
	if errors.As(err, &se) {
		return string(se.Class)
	}
	var ce *kit.CallError
	if errors.As(err, &ce) {
		return string(ce.Code)
	}
	return ""
}

// TestConformance runs the conformance kit (09 Conformance kit) against the Notion fake: manifest lint, the Go ops
// against the manifest, golden cases for every op (testdata/notion), read safety, secrets and targets. The cases
// run in order against one fake, so the writes build on each other.
//
// Reads and writes: requests, projections, previews (the cases), "a page outside the named database is
// refused before anything is read or written" (*_other_database), "a block or database id named as a page is
// refused" (*_not_a_page), "a nested block must be within the page" (block_list_*), and "input in the canonical
// spelling only" (*_compact).
func TestConformance(t *testing.T) {
	tasks, other := fakes.NotionDBTasks, fakes.NotionDBOther
	t1, t2, t3 := fakes.NotionTask1, fakes.NotionTask2, fakes.NotionTask3
	hb := fakes.NotionHandbook
	conformance.Run(t, conformance.Suite{
		Connector: notion.Connector(),
		Manifest:  loadManifest(t),
		Backend:   backend(fakes.NotionToken),
		Cases: []conformance.Case{
			{Name: "page_search", Op: "notion.page.search", Input: `{}`},
			{Name: "page_search_query", Op: "notion.page.search", Input: `{"query":"login","fields":"full"}`},
			{Name: "page_search_paged", Op: "notion.page.search", Input: `{"limit":2,"fields":"minimal"}`, Pages: 1},
			{Name: "database_search", Op: "notion.database.search", Input: `{}`},
			{Name: "database_search_minimal", Op: "notion.database.search", Input: `{"query":"task","fields":"minimal"}`},

			{Name: "page_get", Op: "notion.page.get", Input: `{"page":` + q(t1) + `}`},
			{Name: "page_get_database", Op: "notion.page.get", Input: `{"page":` + q(t1) + `,"database":` + q(tasks) + `}`},
			{Name: "page_get_injection", Op: "notion.page.get", Input: `{"page":` + q(t2) + `}`},
			{Name: "page_get_workspace_page", Op: "notion.page.get", Input: `{"page":` + q(hb) + `,"fields":"minimal"}`},
			{Name: "page_get_other_database", Op: "notion.page.get", Input: `{"page":` + q(t1) + `,"database":` + q(other) + `}`, WantError: "not_found"},
			{Name: "page_get_not_a_page", Op: "notion.page.get", Input: `{"page":` + q(fakes.NotionBlockPara) + `}`, WantError: "not_found"},
			{Name: "page_get_hidden", Op: "notion.page.get", Input: `{"page":` + q(fakes.NotionHidden) + `}`, WantError: "not_found"},
			{Name: "page_get_compact", Op: "notion.page.get", Input: `{"page":` + q(strings.ReplaceAll(t1, "-", "")) + `}`, WantError: "invalid_input"},

			{Name: "database_get", Op: "notion.database.get", Input: `{"database":` + q(tasks) + `}`},
			{Name: "database_get_full", Op: "notion.database.get", Input: `{"database":` + q(other) + `,"fields":"full"}`},
			{Name: "database_get_hidden", Op: "notion.database.get", Input: `{"database":` + q(fakes.NotionDBHidden) + `}`, WantError: "not_found"},
			{Name: "database_query", Op: "notion.database.query", Input: `{"database":` + q(tasks) + `}`},
			{Name: "database_query_status", Op: "notion.database.query", Input: `{"database":` + q(tasks) + `,"status":"In progress","fields":"minimal"}`},
			{Name: "database_query_edited", Op: "notion.database.query", Input: `{"database":` + q(tasks) + `,"status":"Done","edited_after":"2026-01-13T10:00:00+01:00","fields":"minimal"}`},
			{Name: "database_query_paged", Op: "notion.database.query", Input: `{"database":` + q(tasks) + `,"limit":2,"fields":"minimal"}`, Pages: 1},
			{Name: "database_query_bad_time", Op: "notion.database.query", Input: `{"database":` + q(tasks) + `,"edited_after":"yesterday"}`, WantError: "invalid_input"},

			{Name: "block_list", Op: "notion.block.list", Input: `{"page":` + q(hb) + `}`},
			{Name: "block_list_nested", Op: "notion.block.list", Input: `{"page":` + q(hb) + `,"block":` + q(fakes.NotionBlockList) + `,"fields":"full"}`},
			{Name: "block_list_paged", Op: "notion.block.list", Input: `{"page":` + q(hb) + `,"limit":2,"fields":"minimal"}`, Pages: 1},
			{Name: "block_list_subpage_block", Op: "notion.block.list", Input: `{"page":` + q(hb) + `,"block":` + q(fakes.NotionSubpage) + `}`, WantError: "not_found"},
			{Name: "block_list_other_page", Op: "notion.block.list", Input: `{"page":` + q(hb) + `,"block":` + q(fakes.NotionBlockSubText) + `}`, WantError: "not_found"},
			{Name: "block_list_subpage", Op: "notion.block.list", Input: `{"page":` + q(fakes.NotionSubpage) + `}`},
			{Name: "block_list_not_a_page", Op: "notion.block.list", Input: `{"page":` + q(fakes.NotionBlockList) + `}`, WantError: "not_found"},

			{Name: "comment_list", Op: "notion.comment.list", Input: `{"page":` + q(t1) + `}`},
			{Name: "comment_list_other_database", Op: "notion.comment.list", Input: `{"page":` + q(t1) + `,"database":` + q(other) + `}`, WantError: "not_found"},

			// Files (download.go, project_files.go). Reads carry file references, never a signed URL. The
			// suite's Ctx runs no file steps, so a download that passes its metadata step ends in internal
			// (kit.ErrNoDownloader) with the metadata step's reads recorded; download_test.go runs the file step.
			{Name: "block_get", Op: "notion.block.get", Input: `{"block":` + q(fakes.NotionFileBlockPDF) + `}`},
			{Name: "block_get_in_page", Op: "notion.block.get", Input: `{"block":` + q(fakes.NotionFileImage) + `,"page":` + q(fakes.NotionFilesPage) + `,"fields":"full"}`},
			{Name: "block_get_other_page", Op: "notion.block.get", Input: `{"block":` + q(fakes.NotionFileSubBlock) + `,"page":` + q(fakes.NotionFilesPage) + `}`, WantError: "not_found"},
			// A block of a database row names the row's database (the scope partition), with or without the page.
			{Name: "block_get_row", Op: "notion.block.get", Input: `{"block":` + q(fakes.NotionFileRowBlock) + `}`},
			{Name: "block_get_row_in_page", Op: "notion.block.get", Input: `{"block":` + q(fakes.NotionFileRowBlock) + `,"page":` + q(fakes.NotionOther1) + `,"database":` + q(other) + `}`},
			{Name: "block_get_row_other_database", Op: "notion.block.get", Input: `{"block":` + q(fakes.NotionFileRowBlock) + `,"page":` + q(fakes.NotionOther1) + `,"database":` + q(tasks) + `}`, WantError: "not_found"},
			{Name: "block_get_database_without_page", Op: "notion.block.get", Input: `{"block":` + q(fakes.NotionFileBlockPDF) + `,"database":` + q(tasks) + `}`, WantError: "invalid_input"},
			{Name: "block_list_files", Op: "notion.block.list", Input: `{"page":` + q(fakes.NotionFilesPage) + `}`},
			{Name: "page_get_files", Op: "notion.page.get", Input: `{"page":` + q(fakes.NotionOther1) + `}`},
			{Name: "file_download_no_downloader", Op: "notion.file.download", Input: `{"page":` + q(fakes.NotionFilesPage) + `,"block":` + q(fakes.NotionFileBlockPDF) + `,"deliver":"handle"}`, WantError: "internal"},
			{Name: "file_download_nested", Op: "notion.file.download", Input: `{"page":` + q(fakes.NotionFilesPage) + `,"block":` + q(fakes.NotionFileImage) + `}`, WantError: "internal"},
			{Name: "file_download_property", Op: "notion.file.download", Input: `{"page":` + q(fakes.NotionOther1) + `,"database":` + q(other) + `,"property":"ot%3Aat"}`, WantError: "internal"},
			{Name: "file_download_subpage_block", Op: "notion.file.download", Input: `{"page":` + q(fakes.NotionFilesPage) + `,"block":` + q(fakes.NotionFileSubBlock) + `}`, WantError: "file_not_in_target"},
			{Name: "file_download_other_database", Op: "notion.file.download", Input: `{"page":` + q(fakes.NotionOther1) + `,"database":` + q(tasks) + `,"property":"ot%3Aat"}`, WantError: "file_not_in_target"},
			{Name: "file_download_external", Op: "notion.file.download", Input: `{"page":` + q(fakes.NotionFilesPage) + `,"block":` + q(fakes.NotionFileExternal) + `}`, WantError: "file_external"},
			{Name: "file_download_property_external", Op: "notion.file.download", Input: `{"page":` + q(fakes.NotionOther1) + `,"database":` + q(other) + `,"property":"ot%3Aat","index":1}`, WantError: "file_external"},
			// A row's file must name the row's database: the download's scope partition is its database target.
			{Name: "file_download_row_without_database", Op: "notion.file.download", Input: `{"page":` + q(fakes.NotionOther1) + `,"property":"ot%3Aat"}`, WantError: "file_not_in_target"},
			{Name: "file_download_row_block_without_database", Op: "notion.file.download", Input: `{"page":` + q(fakes.NotionOther1) + `,"block":` + q(fakes.NotionFileRowBlock) + `}`, WantError: "file_not_in_target"},
			{Name: "file_download_not_a_file", Op: "notion.file.download", Input: `{"page":` + q(hb) + `,"block":` + q(fakes.NotionBlockPara) + `}`, WantError: "invalid_input"},
			{Name: "file_download_not_files", Op: "notion.file.download", Input: `{"page":` + q(t1) + `,"database":` + q(tasks) + `,"property":"title"}`, WantError: "invalid_input"},
			{Name: "file_download_both", Op: "notion.file.download", Input: `{"page":` + q(fakes.NotionFilesPage) + `,"block":` + q(fakes.NotionFileBlockPDF) + `,"property":"ot%3Aat"}`, WantError: "invalid_input"},
			{Name: "file_download_neither", Op: "notion.file.download", Input: `{"page":` + q(fakes.NotionFilesPage) + `}`, WantError: "invalid_input"},

			{Name: "comment_create", Op: "notion.comment.create", Input: `{"page":` + q(t1) + `,"database":` + q(tasks) + `,"body":"Fixed in the next release.\n**not bold** @bob"}`},
			{Name: "comment_reply", Op: "notion.comment.create", Input: `{"page":` + q(t1) + `,"discussion":` + q(fakes.NotionDiscussion1) + `,"body":"Thanks, verifying."}`},
			{Name: "discussion_get", Op: "notion.discussion.get", Input: `{"page":` + q(t1) + `,"discussion":` + q(fakes.NotionDiscussion1) + `}`},
			{Name: "discussion_get_other_page", Op: "notion.discussion.get", Input: `{"page":` + q(t1) + `,"discussion":` + q(fakes.NotionDiscussion2) + `}`, WantError: "not_found"},
			{Name: "comment_reply_other_page", Op: "notion.comment.create", Input: `{"page":` + q(t1) + `,"discussion":` + q(fakes.NotionDiscussion2) + `,"body":"hello"}`, WantError: "not_found"},
			{Name: "comment_create_blank", Op: "notion.comment.create", Input: `{"page":` + q(t1) + `,"body":"  \n"}`, WantError: "invalid_input"},
			{Name: "comment_create_control", Op: "notion.comment.create", Input: `{"page":` + q(t1) + `,"body":"a\u001b[31mb"}`, WantError: "invalid_input"},
			{Name: "comment_create_other_database", Op: "notion.comment.create", Input: `{"page":` + q(t1) + `,"database":` + q(other) + `,"body":"hi"}`, WantError: "not_found"},

			{Name: "status_update", Op: "notion.page.status.update", Input: `{"page":` + q(t1) + `,"database":` + q(tasks) + `,"property":"Status","status":"Done"}`},
			{Name: "status_update_again", Op: "notion.page.status.update", Input: `{"page":` + q(t1) + `,"property":"Status","status":"Done"}`},
			{Name: "status_update_other_select", Op: "notion.page.status.update", Input: `{"page":` + q(t3) + `,"property":"Priority","status":"Low"}`, WantError: "invalid_input"},
			{Name: "status_update_unknown_option", Op: "notion.page.status.update", Input: `{"page":` + q(t1) + `,"property":"Status","status":"Archived"}`, WantError: "invalid_input"},
			{Name: "status_update_not_status", Op: "notion.page.status.update", Input: `{"page":` + q(t1) + `,"property":"Notes","status":"Done"}`, WantError: "invalid_input"},
			{Name: "status_update_workspace_page", Op: "notion.page.status.update", Input: `{"page":` + q(hb) + `,"property":"Status","status":"Done"}`, WantError: "invalid_input"},
			{Name: "status_update_other_database", Op: "notion.page.status.update", Input: `{"page":` + q(fakes.NotionOther1) + `,"database":` + q(tasks) + `,"property":"Status","status":"Done"}`, WantError: "not_found"},

			// Field updates (1.10.0), on Fix login as the status cases left it (Done). if_updated_at is required and checked
			// after "nothing differs", so a retry of an update that went through succeeds; people are named
			// (notion.user.get).
			{Name: "page_update", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"database":` + q(tasks) + `,"fields":{"Name":"Fix login on mobile","Priority":"Low","Tags":["bug"],"Due":{"start":"2026-02-01","end":"2026-02-03"},"Estimate":5,"Blocked":true,"Notes":"Only on mobile.\nSince 2.4.","Link":null,"Assignee":[` + q(fakes.NotionBob) + `]},"if_updated_at":"2026-01-15T09:30:00.000Z"}`},
			{Name: "page_update_unchanged", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Name":"Fix login on mobile","Priority":"Low","Tags":["bug"],"Due":{"start":"2026-02-01","end":"2026-02-03"},"Estimate":5,"Blocked":true,"Link":null},"if_updated_at":"2026-01-15T09:30:00.000Z"}`},
			{Name: "page_update_retry", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Name":"Fix login on mobile","Assignee":[` + q(fakes.NotionBob) + `]},"if_updated_at":"2026-01-14T09:30:00.000Z"}`},
			{Name: "page_update_by_id", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"tk%3Ast":"In progress","Due":"2026-02-05T09:00:00Z"},"if_updated_at":"2026-01-15T09:30:00.000Z"}`},
			{Name: "page_update_clear", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Priority":null,"Tags":null,"Due":null,"Estimate":null,"Assignee":[],"Notes":null},"if_updated_at":"2026-01-15T09:30:00.000Z"}`},
			{Name: "page_update_workspace_page", Op: "notion.page.update", Input: `{"page":` + q(hb) + `,"fields":{"title":"Team handbook (2027)"},"if_updated_at":"2026-01-13T16:30:00.000Z"}`},
			{Name: "page_update_no_if_updated_at", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Name":"x"}}`, WantError: "invalid_input"},
			{Name: "page_update_unknown_person", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Assignee":["00000000-0000-4000-8000-0000000000ff"]},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
			// The run as approved (RunOnly, no preview gate): what the preview refuses, Run refuses too, nothing written.
			{Name: "page_update_unknown_person_run", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Name":"x","Assignee":["00000000-0000-4000-8000-0000000000ff"]},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input", RunOnly: true},
			{Name: "page_update_conflict", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Name":"x"},"if_updated_at":"2020-01-01T00:00:00.000Z"}`, WantError: "conflict"},
			{Name: "page_update_unknown_option", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Priority":"Urgent"},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
			{Name: "page_update_unknown_property", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Nope":1},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
			{Name: "page_update_computed", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"ID":"KEL-9"},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
			{Name: "page_update_bad_type", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Estimate":"five"},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
			{Name: "page_update_checkbox_null", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Blocked":null},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
			{Name: "page_update_bad_date", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Due":"tomorrow"},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
			{Name: "page_update_bad_person", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Assignee":["bob"]},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
			{Name: "page_update_no_fields", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
			{Name: "page_update_other_database", Op: "notion.page.update", Input: `{"page":` + q(fakes.NotionOther1) + `,"database":` + q(tasks) + `,"fields":{"Name":"x"},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "not_found"},
			// With one declared read left after the page, the people the page doesn't name aren't read: shown by id,
			// marked. The page changed since if_updated_at, so Run sends nothing.
			{Name: "page_update_name_not_read", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Assignee":[` + q(fakes.NotionAlice) + `,` + q(fakes.NotionBob) + `]},"if_updated_at":"2020-01-01T00:00:00.000Z"}`, Reads: 1, WantError: "conflict"},
			// A title can't be cleared (null or empty text).
			{Name: "page_update_title_null", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Name":null},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
			{Name: "page_update_title_empty", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Name":""},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
			// A relation links pages of one database (Tasks, here itself): a page of another is refused when the
			// preview reads it; a page no one can see is refused naming the field.
			{Name: "page_update_relation", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Related":[` + q(t2) + `]},"if_updated_at":"2026-01-15T09:30:00.000Z"}`},
			{Name: "page_update_relation_other_database", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Related":[` + q(fakes.NotionOther1) + `]},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
			{Name: "page_update_relation_other_database_run", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Name":"x","Related":[` + q(fakes.NotionOther1) + `]},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input", RunOnly: true},
			{Name: "page_update_unknown_page", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Related":["00000000-0000-4000-8000-0000000000fe"]},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, WantError: "invalid_input"},
			// Past the read budget the related pages aren't read, so the preview can't check them: Notion leaves the
			// other database's page out, and the result says Related wasn't applied.
			{Name: "page_update_relation_not_applied", Op: "notion.page.update", Input: `{"page":` + q(t1) + `,"fields":{"Related":[` + q(t3) + `,` + q(fakes.NotionOther1) + `]},"if_updated_at":"2026-01-15T09:30:00.000Z"}`, Reads: 1},
			{Name: "user_get", Op: "notion.user.get", Input: `{"user":` + q(fakes.NotionBob) + `}`},
			{Name: "user_get_not_found", Op: "notion.user.get", Input: `{"user":"00000000-0000-4000-8000-0000000000ff"}`, WantError: "not_found"},

			{Name: "block_append", Op: "notion.block.append", Input: `{"page":` + q(hb) + `,"blocks":["First line","# not a heading"]}`},
			{Name: "block_append_todo", Op: "notion.block.append", Input: `{"page":` + q(t1) + `,"database":` + q(tasks) + `,"type":"to_do","blocks":["Check the logs"]}`},
			{Name: "block_append_long", Op: "notion.block.append", Input: `{"page":` + q(hb) + `,"blocks":[` + q(strings.Repeat("ü", 1500)) + `]}`},
			{Name: "block_append_too_big", Op: "notion.block.append", Input: `{"page":` + q(hb) + `,"blocks":[` + strings.TrimSuffix(strings.Repeat(q(strings.Repeat("<", 2000))+",", 50), ",") + `]}`, WantError: "invalid_input"},
			{Name: "block_append_blank", Op: "notion.block.append", Input: `{"page":` + q(hb) + `,"blocks":[" "]}`, WantError: "invalid_input"},
			{Name: "block_append_not_a_page", Op: "notion.block.append", Input: `{"page":` + q(fakes.NotionBlockList) + `,"blocks":["x"]}`, WantError: "not_found"},

			// Uploads (upload.go), after every other case so the blocks they add don't change the goldens above.
			// The suite stages DefaultStage unless a case names its own file.
			{Name: "file_upload", Op: "notion.file.upload", Input: `{"page":` + q(hb) + `,"caption":"Nightly report","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`},
			{Name: "file_upload_image", Op: "notion.file.upload", Input: `{"page":` + q(t1) + `,"database":` + q(tasks) + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`,
				Stage: &conformance.StagedFile{Name: "chart.png", Type: "image/png", Content: []byte("\x89PNG\r\n\x1a\nchart")}},
			{Name: "file_upload_pdf", Op: "notion.file.upload", Input: `{"page":` + q(hb) + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`,
				Stage: &conformance.StagedFile{Name: "terms.pdf", Type: "application/pdf", Content: []byte("%PDF-1.7\n% terms\n")}},
			{Name: "file_upload_other_database", Op: "notion.file.upload", Input: `{"page":` + q(t1) + `,"database":` + q(other) + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`, WantError: "not_found"},
			{Name: "file_upload_not_a_page", Op: "notion.file.upload", Input: `{"page":` + q(fakes.NotionBlockList) + `,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`, WantError: "not_found"},
			{Name: "file_upload_blank_caption", Op: "notion.file.upload", Input: `{"page":` + q(hb) + `,"caption":"  ","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`, WantError: "invalid_input"},
			{Name: "file_upload_no_file", Op: "notion.file.upload", Input: `{"page":` + q(hb) + `}`, WantError: "invalid_input"},
		},
		Aliases: map[string]map[string][]string{
			"page":     {t1: {strings.ToUpper(t1), strings.ReplaceAll(t1, "-", ""), strings.ToUpper(strings.ReplaceAll(t1, "-", ""))}},
			"database": {tasks: {strings.ReplaceAll(tasks, "-", "")}},
			"block":    {fakes.NotionBlockList: {strings.ToUpper(fakes.NotionBlockList)}},
		},
	})
}

// call runs one op on a fresh fake with a token, as the gateway would, and returns its output or error.
func call(t *testing.T, env *fakes.Env, token, op, input string) (any, error) {
	t.Helper()
	m := loadManifest(t)
	var mo manifest.Op
	for _, o := range m.Ops {
		if o.ID == op {
			mo = o
		}
	}
	for _, o := range notion.Ops() {
		if o.Definition().ID == op {
			ctx := conformance.NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_t", Connector: notion.ID}, &conformance.Backend{Client: env.Client(), Credential: token}, fakes.ScriptEpoch)
			ctx.Ops = notion.Ops()
			return o.Invoke(ctx, json.RawMessage(input))
		}
	}
	t.Fatalf("no op %s", op)
	return nil, nil
}

// TestReadOnlyIntegration: an integration with read capabilities only reads; Notion refuses its writes
// (restricted_resource → source_forbidden), and nothing changes.
func TestReadOnlyIntegration(t *testing.T) {
	env := fakes.Start(t)
	tok := fakes.NotionReadToken
	if _, err := call(t, env, tok, "notion.page.get", `{"page":`+q(fakes.NotionTask3)+`}`); err != nil {
		t.Fatalf("read: %v", err)
	}
	if _, err := call(t, env, tok, "notion.comment.create", `{"page":`+q(fakes.NotionTask3)+`,"body":"hi"}`); errClass(err) != "source_forbidden" {
		t.Errorf("comment: %v", err)
	}
	if _, err := call(t, env, tok, "notion.page.status.update", `{"page":`+q(fakes.NotionTask3)+`,"property":"Status","status":"Not started"}`); errClass(err) != "source_forbidden" {
		t.Errorf("status: %v", err)
	}
	if len(env.Notion.Comments(fakes.NotionTask3)) != 0 {
		t.Error("a comment was written")
	}
}

// TestOtherWorkspace: another workspace's integration sees none of the fixtures' pages (not_found), as Notion
// answers for pages not shared with an integration.
func TestOtherWorkspace(t *testing.T) {
	env := fakes.Start(t)
	if _, err := call(t, env, fakes.NotionOtherToken, "notion.page.get", `{"page":`+q(fakes.NotionTask1)+`}`); errClass(err) != "not_found" {
		t.Errorf("page: %v", err)
	}
}
