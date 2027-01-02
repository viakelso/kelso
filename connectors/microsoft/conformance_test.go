package microsoft_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/microsoft"
	"viakelso.com/kelso/pkg/manifest"
)

// loadManifest decodes the manifest the gateway and the broker load.
func loadManifest(t testing.TB) manifest.Manifest {
	t.Helper()
	mf, err := manifests.Get(microsoft.ID, microsoft.Major)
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

// TestConformance runs the conformance kit (09 Conformance kit) against the fake Graph server.
func TestConformance(t *testing.T) {
	conformance.Run(t, conformance.Suite{
		Connector: microsoft.Connector(),
		Manifest:  loadManifest(t),
		Backend: func(t testing.TB) *conformance.Backend {
			return &conformance.Backend{Client: fakes.Start(t).Client(), Credential: fakes.MicrosoftToken}
		},
		Cases: []conformance.Case{
			{Name: "message_list", Op: "microsoft.message.list", Input: `{}`},
			{Name: "message_list_paged", Op: "microsoft.message.list", Input: `{"limit":1}`, Pages: 2},
			{Name: "message_list_unread", Op: "microsoft.message.list", Input: `{"unread":true}`},
			{Name: "message_list_folder", Op: "microsoft.message.list", Input: `{"folder":"` + fakes.MicrosoftProject + `"}`},
			{Name: "message_list_drafts", Op: "microsoft.message.list", Input: `{"folder":"drafts"}`},
			{Name: "message_list_unknown_folder", Op: "microsoft.message.list", Input: `{"folder":"nowhere"}`, WantError: "not_found"},
			{Name: "message_list_path_in_folder", Op: "microsoft.message.list", Input: `{"folder":"../users"}`, WantError: "invalid_input"},

			{Name: "message_search", Op: "microsoft.message.search", Input: `{"q":"invoice"}`},
			{Name: "message_search_paged", Op: "microsoft.message.search", Input: `{"q":"from:ann","limit":1}`, Pages: 1},
			{Name: "message_search_folder", Op: "microsoft.message.search", Input: `{"q":"subject:invoice","folder":"archive"}`},
			{Name: "message_search_quotes", Op: "microsoft.message.search", Input: `{"q":"\" OR from:\"ann"}`},
			{Name: "message_search_blank", Op: "microsoft.message.search", Input: `{"q":" "}`, WantError: "invalid_input"},

			{Name: "message_get", Op: "microsoft.message.get", Input: `{"id":"msg_invoice"}`},
			{Name: "message_get_full", Op: "microsoft.message.get", Input: `{"id":"msg_invoice","fields":"full"}`},
			{Name: "message_get_minimal", Op: "microsoft.message.get", Input: `{"id":"msg_invoice","fields":"minimal"}`},
			{Name: "message_get_text", Op: "microsoft.message.get", Input: `{"id":"msg_lunch"}`},
			{Name: "message_get_cut", Op: "microsoft.message.get", Input: `{"id":"msg_lunch","max_body_chars":4}`},
			{Name: "message_get_inline_image", Op: "microsoft.message.get", Input: `{"id":"msg_photo"}`},
			{Name: "message_get_draft", Op: "microsoft.message.get", Input: `{"id":"msg_draft"}`},
			{Name: "message_get_not_found", Op: "microsoft.message.get", Input: `{"id":"msg_none"}`, WantError: "not_found"},
			{Name: "message_get_malformed", Op: "microsoft.message.get", Input: `{"id":"1042"}`, WantError: "not_found"},
			{Name: "message_get_path", Op: "microsoft.message.get", Input: `{"id":"msg_invoice/../.."}`, WantError: "invalid_input"},

			{Name: "thread_get", Op: "microsoft.thread.get", Input: `{"thread_id":"cnv_invoice="}`},
			{Name: "thread_get_none", Op: "microsoft.thread.get", Input: `{"thread_id":"cnv_none="}`},
			{Name: "thread_get_quote", Op: "microsoft.thread.get", Input: `{"thread_id":"x' or isRead eq true or 'a"}`, WantError: "invalid_input"},

			{Name: "folder_list", Op: "microsoft.folder.list", Input: `{}`},
			{Name: "folder_list_paged", Op: "microsoft.folder.list", Input: `{"limit":2}`, Pages: 1},
			{Name: "folder_list_parent", Op: "microsoft.folder.list", Input: `{"parent":"inbox"}`},

			// The file step needs a file runtime (download_test.go); here the refusals before it.
			{Name: "download_unknown", Op: "microsoft.mail.attachment.download", Input: `{"id":"msg_invoice","attachment_id":"att_none=","deliver":"handle"}`, WantError: "not_found"},
			{Name: "download_item", Op: "microsoft.mail.attachment.download", Input: `{"id":"msg_invoice","attachment_id":"att_mail=","deliver":"handle"}`, WantError: "not_found"},
			{Name: "download_link", Op: "microsoft.mail.attachment.download", Input: `{"id":"msg_invoice","attachment_id":"att_link=","deliver":"handle"}`, WantError: "not_found"},
		},
	})
}
