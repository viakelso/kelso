package google_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// loadManifest decodes the embedded google manifest, major 1 (unknown fields are an error).
func loadManifest(t testing.TB) manifest.Manifest {
	t.Helper()
	m, err := manifests.Get(google.ID, google.Major)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(m.JSON))
	dec.DisallowUnknownFields()
	var out manifest.Manifest
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func backend(t testing.TB) *conformance.Backend {
	env := fakes.Start(t)
	return &conformance.Backend{Client: env.Client(), Credential: fakes.GoogleToken, Tools: fakes.GoogleTools{Env: env}}
}

// TestConformance runs the conformance kit: manifest lint, definitions against the manifest, golden cases per op
// against the Gmail fake, read safety, secrets in errors and target canonicalisation.
func TestConformance(t *testing.T) {
	recipients := map[string][]string{
		"ann@example.com": {"Ann <ann@example.com>", "ANN@Example.COM", `"Doe, Ann" <Ann@example.com>`, "<ann@EXAMPLE.com>"},
		"bob@example.com": {"Bob Colleague <bob@example.com>", "Bob@Example.com"},
	}
	conformance.Run(t, conformance.Suite{
		Connector: google.Connector(),
		Manifest:  loadManifest(t),
		Backend:   backend,
		// The account the broker pinned: "primary" canonicalises to it.
		Connection: kit.Connection{Account: account},
		Cases: []conformance.Case{
			{Name: "message_list", Op: "google.message.list", Input: `{}`},
			{Name: "message_list_paged", Op: "google.message.list", Input: `{"limit":5}`, Pages: 2},
			{Name: "message_list_labels", Op: "google.message.list", Input: `{"labels":["INBOX","UNREAD"]}`},
			{Name: "message_list_spam_trash", Op: "google.message.list", Input: `{"labels":["CATEGORY_PROMOTIONS"],"include_spam_trash":true}`},
			{Name: "message_list_bad_label", Op: "google.message.list", Input: `{"labels":["IN BOX"]}`, WantError: "invalid_input"},
			{Name: "message_list_negative_limit", Op: "google.message.list", Input: `{"limit":-1}`, WantError: "invalid_input"},
			{Name: "message_search", Op: "google.message.search", Input: `{"q":"code"}`},
			{Name: "message_search_from", Op: "google.message.search", Input: `{"q":"from:bob","limit":1}`, Pages: 1},
			{Name: "message_search_none", Op: "google.message.search", Input: `{"q":"no-such-words-anywhere"}`},
			{Name: "message_search_blank", Op: "google.message.search", Input: `{"q":"   "}`, WantError: "invalid_input"},
			{Name: "message_search_missing_q", Op: "google.message.search", Input: `{}`, WantError: "invalid_input"},
			{Name: "message_get", Op: "google.message.get", Input: `{"id":"` + fakes.GmailSignInCode + `"}`},
			{Name: "message_get_minimal", Op: "google.message.get", Input: `{"id":"` + fakes.GmailNewsletter + `","fields":"minimal"}`},
			{Name: "message_get_full", Op: "google.message.get", Input: `{"id":"` + fakes.GmailCodeGerman + `","fields":"full"}`},
			{Name: "message_get_truncated", Op: "google.message.get", Input: `{"id":"` + fakes.GmailInjection + `","max_body_chars":20}`},
			// By the tools of Google's MCP server.
			{Name: "message_search_tool", Op: "google.message.search", Input: `{"q":"from:bob","limit":1}`, Pages: 1, ByTool: true},
			{Name: "message_get_tool", Op: "google.message.get", Input: `{"id":"` + fakes.GmailInvoice + `"}`, ByTool: true},
			{Name: "message_get_not_found", Op: "google.message.get", Input: `{"id":"nosuchmessage"}`, WantError: "not_found"},
			{Name: "message_get_traversal", Op: "google.message.get", Input: `{"id":".."}`, WantError: "invalid_input"},
			{Name: "message_get_unknown_field", Op: "google.message.get", Input: `{"id":"x","format":"raw"}`, WantError: "invalid_input"},
			// Attachments: the file step needs a file runtime (download_test.go); here the refusals before it.
			{Name: "attachment_download_no_part", Op: "google.mail.attachment.download", Input: `{"id":"` + fakes.GmailSignInCode + `","part_id":"1","deliver":"handle"}`, WantError: "not_found"},
			{Name: "attachment_download_not_found", Op: "google.mail.attachment.download", Input: `{"id":"nosuchmessage","part_id":"1"}`, WantError: "not_found"},
			{Name: "attachment_download_bad_part", Op: "google.mail.attachment.download", Input: `{"id":"` + fakes.GmailSignInCode + `","part_id":"../1"}`, WantError: "invalid_input"},
			{Name: "attachment_download_bad_deliver", Op: "google.mail.attachment.download", Input: `{"id":"` + fakes.GmailSignInCode + `","part_id":"1","deliver":"path"}`, WantError: "invalid_input"},
			{Name: "message_send", Op: "google.message.send", Input: `{"to":["Ann <ann@example.com>"],"cc":["bob@example.com"],"subject":"Notes from today","body":"Hi Ann,\n\nhere they are.\n"}`},
			{Name: "message_send_reply", Op: "google.message.send", Input: `{"to":["bob@example.com"],"subject":"Re: Lunch on Friday?","body":"Yes, 12:30 works.","thread_id":"t` + fakes.GmailPlain + `","in_reply_to":"<lunch-1@example.com>"}`},
			{Name: "message_send_reply_references", Op: "google.message.send", Input: `{"to":["bob@example.com"],"subject":"Re: Lunch on Friday?","body":"Yes, 12:30 works.","thread_id":"t` + fakes.GmailPlain + `","in_reply_to":"<lunch-1@example.com>","references":["<plans-0@example.com>","<lunch-1@example.com>"]}`},
			{Name: "message_send_unicode", Op: "google.message.send", Input: `{"to":["Zoë Ünal <zoe@example.com>"],"bcc":["\"Doe, Ann\" <ann@example.com>"],"subject":"Grüße =?aus?= Köln","body":"Bis bald"}`},
			{Name: "message_send_no_recipients", Op: "google.message.send", Input: `{"subject":"x","body":"y"}`, WantError: "invalid_input"},
			{Name: "message_send_blank_subject", Op: "google.message.send", Input: `{"to":["ann@example.com"],"subject":" ","body":"y"}`, WantError: "invalid_input"},
			{Name: "message_send_subject_injection", Op: "google.message.send", Input: `{"to":["ann@example.com"],"subject":"hi\r\nBcc: mallory@outside.example.net","body":"y"}`, WantError: "invalid_input"},
			{Name: "message_send_address_injection", Op: "google.message.send", Input: `{"to":["ann@example.com\r\nBcc: mallory@outside.example.net"],"subject":"hi","body":"y"}`, WantError: "invalid_input"},
			{Name: "message_send_half_reply", Op: "google.message.send", Input: `{"to":["ann@example.com"],"subject":"Re: x","body":"y","thread_id":"t1"}`, WantError: "invalid_input"},
			// mail
			{Name: "message_labels_archive_read", Op: "google.message.labels.update", Input: `{"id":"` + fakes.GmailPlain + `","remove":["INBOX","unread"]}`},
			{Name: "message_labels_star", Op: "google.message.labels.update", Input: `{"id":"` + fakes.GmailInvoice + `","add":["STARRED","` + fakes.GmailUserLabel + `"]}`},
			{Name: "message_labels_trash", Op: "google.message.labels.update", Input: `{"id":"` + fakes.GmailPlain + `","add":["TRASH"]}`, WantError: "invalid_input"},
			{Name: "message_labels_both", Op: "google.message.labels.update", Input: `{"id":"` + fakes.GmailPlain + `","add":["STARRED"],"remove":["starred"]}`, WantError: "invalid_input"},
			{Name: "message_labels_none", Op: "google.message.labels.update", Input: `{"id":"` + fakes.GmailPlain + `"}`, WantError: "invalid_input"},
			{Name: "message_labels_not_found", Op: "google.message.labels.update", Input: `{"id":"nosuchmessage","add":["STARRED"]}`, WantError: "not_found"},
			{Name: "thread_get", Op: "google.thread.get", Input: `{"id":"t` + fakes.GmailInjection + `"}`},
			{Name: "thread_get_not_found", Op: "google.thread.get", Input: `{"id":"tnosuch"}`, WantError: "not_found"},
			{Name: "label_list", Op: "google.label.list", Input: `{}`},
			{Name: "history_list_start", Op: "google.history.list", Input: `{}`},
			{Name: "history_list_empty", Op: "google.history.list", Input: `{"start_history_id":"424242","label":"inbox"}`},
			{Name: "history_list_too_old", Op: "google.history.list", Input: `{"start_history_id":"1"}`, WantError: "not_found"},
			{Name: "history_list_cursor_without_start", Op: "google.history.list", Input: `{"cursor":"kc1.x"}`, WantError: "cursor_invalid"},
			// calendar
			{Name: "calendar_list", Op: "google.calendar.list", Input: `{}`},
			{Name: "event_list", Op: "google.calendar.event.list", Input: `{"calendar":"primary"}`},
			{Name: "event_list_paged", Op: "google.calendar.event.list", Input: `{"calendar":"primary","limit":2,"fields":"full"}`, Pages: 1},
			{Name: "event_list_window", Op: "google.calendar.event.list", Input: `{"calendar":"Team.Kelso@group.calendar.google.com","time_min":"2026-01-15T00:00:00Z","time_max":"2026-01-16T00:00:00Z","single_events":true}`},
			{Name: "event_list_bad_calendar", Op: "google.calendar.event.list", Input: `{"calendar":"../users"}`, WantError: "invalid_input"},
			{Name: "event_get", Op: "google.calendar.event.get", Input: `{"calendar":"primary","event":"` + fakes.CalendarReview + `"}`},
			{Name: "event_get_injection", Op: "google.calendar.event.get", Input: `{"calendar":"primary","event":"` + fakes.CalendarInjection + `","fields":"full"}`},
			{Name: "event_get_not_found", Op: "google.calendar.event.get", Input: `{"calendar":"primary","event":"nosuchevent"}`, WantError: "not_found"},
			{Name: "event_create", Op: "google.calendar.event.create", Input: `{"calendar":"primary","summary":"Planning","description":"Bring numbers.","location":"Room 4021","start":"2026-01-22T10:00:00+01:00","end":"2026-01-22T11:00:00+01:00","time_zone":"Europe/Berlin","attendees":["Ann <ann@example.com>","bob@example.com","ANN@example.com"]}`},
			{Name: "event_create_all_day", Op: "google.calendar.event.create", Input: `{"calendar":"primary","summary":"Offsite","start":"2026-02-02","end":"2026-02-04","send_updates":"none"}`},
			{Name: "event_create_mixed_span", Op: "google.calendar.event.create", Input: `{"calendar":"primary","summary":"x","start":"2026-02-02","end":"2026-02-02T10:00:00Z"}`, WantError: "invalid_input"},
			{Name: "event_create_backwards", Op: "google.calendar.event.create", Input: `{"calendar":"primary","summary":"x","start":"2026-02-02T10:00:00Z","end":"2026-02-02T09:00:00Z"}`, WantError: "invalid_input"},
			{Name: "event_create_bad_attendee", Op: "google.calendar.event.create", Input: `{"calendar":"primary","summary":"x","start":"2026-02-02","end":"2026-02-03","attendees":["ann@example.com\r\nBcc: x@y.example"]}`, WantError: "invalid_input"},
			{Name: "event_create_blank", Op: "google.calendar.event.create", Input: `{"calendar":"primary","summary":"  ","start":"2026-02-02","end":"2026-02-03"}`, WantError: "invalid_input"},
			{Name: "event_update", Op: "google.calendar.event.update", Input: `{"calendar":"primary","event":"` + fakes.CalendarStandup + `","summary":"Daily standup (short)","start":"2026-01-15T09:00:00+01:00","end":"2026-01-15T09:10:00+01:00","attendees":["bob@example.com","carol@example.com"]}`},
			{Name: "event_update_location", Op: "google.calendar.event.update", Input: `{"calendar":"primary","event":"` + fakes.CalendarHoliday + `","location":"","send_updates":"none"}`},
			{Name: "event_update_nothing", Op: "google.calendar.event.update", Input: `{"calendar":"primary","event":"` + fakes.CalendarHoliday + `"}`, WantError: "invalid_input"},
			{Name: "event_update_half_span", Op: "google.calendar.event.update", Input: `{"calendar":"primary","event":"` + fakes.CalendarHoliday + `","start":"2026-01-19"}`, WantError: "invalid_input"},
			{Name: "event_update_removes", Op: "google.calendar.event.update", Input: `{"calendar":"primary","event":"` + fakes.CalendarStandup + `","attendees":["carol@example.com"],"removed_attendees":["Bob@Example.com"]}`},
			{Name: "event_update_removes_unnamed", Op: "google.calendar.event.update", Input: `{"calendar":"primary","event":"` + fakes.CalendarReview + `","attendees":[]}`, WantError: "conflict"},
			{Name: "event_update_removes_wrong", Op: "google.calendar.event.update", Input: `{"calendar":"primary","event":"` + fakes.CalendarReview + `","attendees":["partner@outside.example.net"],"removed_attendees":["carol@example.com"]}`, WantError: "conflict"},
			{Name: "event_update_mails_unlisted", Op: "google.calendar.event.update", Input: `{"calendar":"primary","event":"` + fakes.CalendarReview + `","summary":"Review"}`, WantError: "conflict"},
			{Name: "event_update_quietly", Op: "google.calendar.event.update", Input: `{"calendar":"primary","event":"` + fakes.CalendarStandup + `","summary":"Standup","send_updates":"none"}`},
			{Name: "event_update_series", Op: "google.calendar.event.update", Input: `{"calendar":"` + fakes.CalendarTeam + `","event":"` + fakes.CalendarSeries + `","start":"2026-02-02T10:00:00+01:00","end":"2026-02-02T10:30:00+01:00","time_zone":"Europe/Berlin"}`},
			{Name: "event_update_bidi", Op: "google.calendar.event.update", Input: `{"calendar":"primary","event":"` + fakes.CalendarHoliday + `","description":"pay \u202eredro","send_updates":"none"}`, WantError: "invalid_input"},
			{Name: "event_update_zone_alone", Op: "google.calendar.event.update", Input: `{"calendar":"primary","event":"` + fakes.CalendarHoliday + `","time_zone":"Europe/Berlin"}`, WantError: "invalid_input"},
			{Name: "event_create_format_char", Op: "google.calendar.event.create", Input: `{"calendar":"primary","summary":"Pay\u200binvoice","start":"2026-02-02","end":"2026-02-03"}`, WantError: "invalid_input"},
			{Name: "event_create_lookalike", Op: "google.calendar.event.create", Input: `{"calendar":"primary","summary":"Board","start":"2026-02-02","end":"2026-02-03","attendees":["\"ceo@corp.example\" <x@evil.example>"]}`},
			{Name: "event_create_unknown_calendar", Op: "google.calendar.event.create", Input: `{"calendar":"nobody@example.com","summary":"x","start":"2026-02-02","end":"2026-02-03"}`, WantError: "not_found"},
			{Name: "event_respond", Op: "google.calendar.event.respond", Input: `{"calendar":"primary","event":"` + fakes.CalendarReview + `","response":"accepted","organizer":"Partner@Outside.example.net"}`},
			{Name: "event_respond_wrong_organizer", Op: "google.calendar.event.respond", Input: `{"calendar":"primary","event":"` + fakes.CalendarReview + `","response":"accepted","organizer":"someone@example.com"}`, WantError: "conflict"},
			{Name: "event_respond_quietly", Op: "google.calendar.event.respond", Input: `{"calendar":"primary","event":"` + fakes.CalendarInjection + `","response":"declined","organizer":"mallory@outside.example.net","send_updates":"none"}`},
			{Name: "event_respond_not_invited", Op: "google.calendar.event.respond", Input: `{"calendar":"primary","event":"` + fakes.CalendarHoliday + `","response":"tentative","organizer":"` + fakes.GmailAddress + `"}`, WantError: "conflict"},
			{Name: "event_respond_bad", Op: "google.calendar.event.respond", Input: `{"calendar":"primary","event":"` + fakes.CalendarReview + `","response":"maybe","organizer":"partner@outside.example.net"}`, WantError: "invalid_input"},
			// drive
			{Name: "file_search", Op: "google.drive.file.search", Input: `{"folder":"root"}`},
			{Name: "file_search_paged", Op: "google.drive.file.search", Input: `{"limit":4}`, Pages: 1},
			{Name: "file_search_text", Op: "google.drive.file.search", Input: `{"text":"ann's plan"}`},
			{Name: "file_search_tool", Op: "google.drive.file.search", Input: `{"text":"ann's plan"}`, ByTool: true},
			{Name: "file_search_blank", Op: "google.drive.file.search", Input: `{"name":"  "}`, WantError: "invalid_input"},
			{Name: "file_search_bad_time", Op: "google.drive.file.search", Input: `{"modified_after":"yesterday"}`, WantError: "invalid_input"},
			{Name: "file_get", Op: "google.drive.file.get", Input: `{"id":"` + fakes.DriveNotes + `"}`},
			{Name: "file_get_shortcut", Op: "google.drive.file.get", Input: `{"id":"` + fakes.DriveShortcut + `"}`},
			{Name: "file_get_tool", Op: "google.drive.file.get", Input: `{"id":"` + fakes.DriveNotes + `"}`, ByTool: true},
			{Name: "file_get_not_found", Op: "google.drive.file.get", Input: `{"id":"nosuchfile"}`, WantError: "not_found"},
			{Name: "file_get_traversal", Op: "google.drive.file.get", Input: `{"id":"../about"}`, WantError: "invalid_input"},
			{Name: "file_text", Op: "google.drive.file.text.get", Input: `{"id":"` + fakes.DriveNotes + `"}`},
			{Name: "file_text_document", Op: "google.drive.file.text.get", Input: `{"id":"` + fakes.DriveDocument + `"}`},
			{Name: "file_text_sheet", Op: "google.drive.file.text.get", Input: `{"id":"` + fakes.DriveSheet + `"}`},
			{Name: "file_text_injection", Op: "google.drive.file.text.get", Input: `{"id":"` + fakes.DriveInjection + `"}`},
			{Name: "file_text_cut", Op: "google.drive.file.text.get", Input: `{"id":"` + fakes.DriveNotes + `","max_chars":5}`},
			{Name: "file_text_tool", Op: "google.drive.file.text.get", Input: `{"id":"` + fakes.DriveDocument + `"}`, ByTool: true},
			{Name: "file_text_pdf", Op: "google.drive.file.text.get", Input: `{"id":"` + fakes.DrivePDF + `"}`, WantError: "invalid_input"},
			{Name: "file_text_folder", Op: "google.drive.file.text.get", Input: `{"id":"` + fakes.DriveFolder + `"}`, WantError: "invalid_input"},
			{Name: "file_text_shortcut", Op: "google.drive.file.text.get", Input: `{"id":"` + fakes.DriveShortcut + `"}`, WantError: "invalid_input"},
			{Name: "file_text_not_utf8", Op: "google.drive.file.text.get", Input: `{"id":"` + fakes.DriveLatin + `"}`, WantError: "invalid_input"},
			{Name: "file_text_not_found", Op: "google.drive.file.text.get", Input: `{"id":"nosuchfile"}`, WantError: "not_found"},
			// 1.6.0: trash
			{Name: "message_trash", Op: "google.message.trash", Input: `{"id":"` + fakes.GmailInvoice + `"}`},
			{Name: "message_trash_not_found", Op: "google.message.trash", Input: `{"id":"nosuchmessage"}`, WantError: "not_found"},
			{Name: "message_untrash", Op: "google.message.untrash", Input: `{"id":"` + fakes.GmailPlain + `"}`},
			{Name: "message_trash_bad_id", Op: "google.message.trash", Input: `{"id":"../x"}`, WantError: "invalid_input"},
			// 1.6.0: drafts. The cases share one fake mailbox and run in order: sends before the drafts change.
			{Name: "draft_list", Op: "google.draft.list", Input: `{}`},
			{Name: "draft_list_paged", Op: "google.draft.list", Input: `{"limit":1}`, Pages: 1},
			{Name: "draft_get", Op: "google.draft.get", Input: `{"id":"` + fakes.GmailDraftNotes + `"}`},
			{Name: "draft_get_reply", Op: "google.draft.get", Input: `{"id":"` + fakes.GmailDraftReply + `","fields":"full"}`},
			{Name: "draft_get_not_found", Op: "google.draft.get", Input: `{"id":"rnosuch"}`, WantError: "not_found"},
			// 1.9.0: the raw draft, which google.draft.send and update check.
			{Name: "draft_raw_get", Op: "google.draft.raw.get", Input: `{"id":"` + fakes.GmailDraftNotes + `"}`},
			{Name: "draft_raw_get_not_found", Op: "google.draft.raw.get", Input: `{"id":"rnosuch"}`, WantError: "not_found"},
			{Name: "draft_send_old_version", Op: "google.draft.send", Input: `{"id":"` + fakes.GmailDraftNotes + `","version":"md4999","to":["ann@example.com"],"cc":["bob@example.com"],"bcc":["zoe@example.com"]}`, WantError: "conflict"},
			{Name: "draft_send_hidden_bcc", Op: "google.draft.send", Input: `{"id":"` + fakes.GmailDraftNotes + `","version":"md5001","to":["ann@example.com"],"cc":["bob@example.com"]}`, WantError: "conflict"},
			{Name: "draft_send_no_recipients", Op: "google.draft.send", Input: `{"id":"` + fakes.GmailDraftNotes + `","version":"md5001"}`, WantError: "invalid_input"},
			{Name: "draft_send", Op: "google.draft.send", Input: `{"id":"` + fakes.GmailDraftNotes + `","version":"md5001","to":["Ann <ann@example.com>"],"cc":["bob@example.com"],"bcc":["zoe@example.com"]}`},
			{Name: "draft_send_gone", Op: "google.draft.send", Input: `{"id":"` + fakes.GmailDraftNotes + `","version":"md5001","to":["ann@example.com"],"cc":["bob@example.com"],"bcc":["zoe@example.com"]}`, WantError: "not_found"},
			{Name: "draft_update", Op: "google.draft.update", Input: `{"id":"` + fakes.GmailDraftReply + `","to":["bob@example.com"],"cc":["carol@example.com"],"subject":"Re: Lunch on Friday?","body":"Yes, 12:30 works. Carol joins.","thread_id":"t` + fakes.GmailPlain + `","in_reply_to":"<lunch-1@example.com>"}`},
			{Name: "draft_update_not_found", Op: "google.draft.update", Input: `{"id":"rnosuch","to":["ann@example.com"],"subject":"x","body":"y"}`, WantError: "not_found"},
			{Name: "draft_delete", Op: "google.draft.delete", Input: `{"id":"` + fakes.GmailDraftReply + `"}`},
			{Name: "draft_delete_gone", Op: "google.draft.delete", Input: `{"id":"` + fakes.GmailDraftReply + `"}`, WantError: "not_found"}, // the preview's read
			{Name: "draft_delete_bad_id", Op: "google.draft.delete", Input: `{"id":"a/b"}`, WantError: "invalid_input"},
			{Name: "draft_create", Op: "google.draft.create", Input: `{"to":["Ann <ann@example.com>"],"cc":["bob@example.com"],"subject":"Plan for Monday","body":"Hi Ann,\n\nthe plan is below.\n"}`},
			{Name: "draft_create_reply", Op: "google.draft.create", Input: `{"to":["bob@example.com"],"subject":"Re: Lunch on Friday?","body":"Maybe 13:00?","thread_id":"t` + fakes.GmailPlain + `","in_reply_to":"<lunch-1@example.com>"}`},
			{Name: "draft_create_reply_references", Op: "google.draft.create", Input: `{"to":["bob@example.com"],"subject":"Re: Lunch on Friday?","body":"Maybe 13:00?","thread_id":"t` + fakes.GmailPlain + `","in_reply_to":"<lunch-1@example.com>","references":["<plans-0@example.com>"]}`},
			{Name: "draft_create_lookalike", Op: "google.draft.create", Input: `{"to":["\"ceo@corp.example\" <x@evil.example>"],"subject":"Wire","body":"y"}`},
			{Name: "draft_create_no_recipients", Op: "google.draft.create", Input: `{"subject":"x","body":"y"}`, WantError: "invalid_input"},
			{Name: "draft_create_subject_injection", Op: "google.draft.create", Input: `{"to":["ann@example.com"],"subject":"hi\r\nBcc: mallory@outside.example.net","body":"y"}`, WantError: "invalid_input"},
			// 1.8.0: mail with a staged attachment (Gmail's media upload path)
			{Name: "message_attach_send", Op: "google.message.attach.send", Input: `{"to":["Ann <ann@example.com>"],"subject":"The report","body":"Hi Ann,\n\nthe report is attached.\n",` + stage + `}`,
				Stage: &conformance.StagedFile{Name: "report.pdf", Type: "application/pdf", Content: []byte("%PDF-1.7\n" + strings.Repeat("0123456789", 20) + "\n%%EOF\n")}},
			{Name: "message_attach_send_reply", Op: "google.message.attach.send", Input: `{"to":["bob@example.com"],"subject":"Re: Lunch on Friday?","body":"The menu.","thread_id":"t` + fakes.GmailPlain + `","in_reply_to":"<lunch-1@example.com>",` + stage + `}`},
			{Name: "message_attach_send_odd_name", Op: "google.message.attach.send", Input: `{"to":["ann@example.com"],"subject":"x","body":"y",` + stage + `}`,
				Stage: &conformance.StagedFile{Name: "Grüße \"final\".txt", Type: "text/plain", Content: []byte("a")}},
			{Name: "message_attach_send_too_large", Op: "google.message.attach.send", Input: `{"to":["ann@example.com"],"subject":"x","body":"y",` + stage + `}`,
				Stage: &conformance.StagedFile{Name: "big.bin", Type: "application/octet-stream", Content: make([]byte, 26900000)}, WantError: "file_too_large"},
			{Name: "message_attach_send_no_recipients", Op: "google.message.attach.send", Input: `{"subject":"x","body":"y",` + stage + `}`, WantError: "invalid_input"},
			{Name: "message_attach_send_no_file", Op: "google.message.attach.send", Input: `{"to":["ann@example.com"],"subject":"x","body":"y"}`, WantError: "invalid_input"},
			{Name: "message_attach_send_several", Op: "google.message.attach.send", Input: `{"to":["Ann <ann@example.com>"],"subject":"Photos and the report","body":"All attached.",` + stages(3) + `}`,
				Stages: []conformance.StagedFile{
					{Name: "report.pdf", Type: "application/pdf", Content: []byte("%PDF-1.7\n%%EOF\n")},
					{Name: "one.png", Type: "image/png", Content: []byte("\x89PNG\r\n\x1a\n\x00one")},
					{Name: "two.jpg", Type: "image/jpeg", Content: []byte("\xff\xd8\xff\xe0two")}}},
			{Name: "message_attach_send_several_too_large", Op: "google.message.attach.send", Input: `{"to":["ann@example.com"],"subject":"x","body":"y",` + stages(2) + `}`,
				Stages: []conformance.StagedFile{
					{Name: "a.bin", Type: "application/octet-stream", Content: make([]byte, 14000000)},
					{Name: "b.bin", Type: "application/octet-stream", Content: make([]byte, 13000000)}}, WantError: "file_too_large"},
			{Name: "draft_attach_create", Op: "google.draft.attach.create", Input: `{"to":["Ann <ann@example.com>"],"subject":"Photos","body":"Draft with a photo.",` + stage + `}`,
				Stage: &conformance.StagedFile{Name: "photo.png", Type: "image/png", Content: []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")}},
			{Name: "draft_attach_create_reply", Op: "google.draft.attach.create", Input: `{"to":["bob@example.com"],"subject":"Re: Lunch on Friday?","body":"Draft reply.","thread_id":"t` + fakes.GmailPlain + `","in_reply_to":"<lunch-1@example.com>",` + stage + `}`},
			{Name: "draft_attach_create_too_large", Op: "google.draft.attach.create", Input: `{"to":["ann@example.com"],"subject":"x","body":"y",` + stage + `}`,
				Stage: &conformance.StagedFile{Name: "big.bin", Type: "application/octet-stream", Content: make([]byte, 26900000)}, WantError: "file_too_large"},
			// 1.6.0: calendar delete, after the other calendar cases (it deletes their events; event_update_removes left
			// carol as the standup's only attendee)
			{Name: "event_delete_unnamed", Op: "google.calendar.event.delete", Input: `{"calendar":"primary","event":"` + fakes.CalendarStandup + `","send_updates":"all"}`, WantError: "conflict"},
			{Name: "event_delete_wrong_attendee", Op: "google.calendar.event.delete", Input: `{"calendar":"primary","event":"` + fakes.CalendarStandup + `","send_updates":"all","attendees":["bob@example.com"]}`, WantError: "conflict"},
			{Name: "event_delete_attendees_without_mail", Op: "google.calendar.event.delete", Input: `{"calendar":"primary","event":"` + fakes.CalendarStandup + `","attendees":["bob@example.com"]}`, WantError: "invalid_input"},
			{Name: "event_delete_cancels", Op: "google.calendar.event.delete", Input: `{"calendar":"primary","event":"` + fakes.CalendarStandup + `","send_updates":"all","attendees":["Carol@Example.com"]}`},
			{Name: "event_delete", Op: "google.calendar.event.delete", Input: `{"calendar":"primary","event":"` + fakes.CalendarHoliday + `"}`},
			{Name: "event_delete_again", Op: "google.calendar.event.delete", Input: `{"calendar":"primary","event":"` + fakes.CalendarHoliday + `"}`},
			{Name: "event_delete_invited", Op: "google.calendar.event.delete", Input: `{"calendar":"primary","event":"` + fakes.CalendarReview + `","send_updates":"none"}`},
			{Name: "event_delete_series", Op: "google.calendar.event.delete", Input: `{"calendar":"` + fakes.CalendarTeam + `","event":"` + fakes.CalendarSeries + `"}`},
			{Name: "event_delete_not_found", Op: "google.calendar.event.delete", Input: `{"calendar":"primary","event":"nosuchevent"}`, WantError: "not_found"},
		},
		Aliases: map[string]map[string][]string{"to": recipients, "cc": recipients, "bcc": recipients, "recipient": recipients,
			"attendees": recipients, "attendee": recipients, "removed_attendees": recipients, "organizer": recipients,
			"calendar": {"team.kelso@group.calendar.google.com": {"Team.Kelso@group.calendar.google.com", " team.kelso@GROUP.calendar.google.com "},
				account: {"primary", " primary ", strings.ToUpper(account)}},
			"label": {"INBOX": {"inbox", "Inbox"}}},
	})
}

func manifestOp(t testing.TB, m manifest.Manifest, id string) manifest.Op {
	t.Helper()
	for _, o := range m.Ops {
		if o.ID == id {
			return o
		}
	}
	t.Fatalf("no manifest op %s", id)
	return manifest.Op{}
}

var fakeNow = testkit.Epoch

const stage = `"files":[{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}]`

// stages names n staged files (conformance.StageID).
func stages(n int) string {
	var refs []string
	for i := range n {
		refs = append(refs, `{"stage":"`+conformance.StageID(i)+`"}`)
	}
	return `"files":[` + strings.Join(refs, ",") + `]`
}
