package google_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
)

// Every value used by a projection stays part of the tool's definition, including list elements and optional fields.
// A changed definition must stop the call before the changed tool runs.
func TestGoogleToolOutputDefinitionChanges(t *testing.T) {
	const event = "id status summary description location start.dateTime start.date start.timeZone end.dateTime end.date end.timeZone organizer.email organizer.displayName organizer.self attendees[*].email attendees[*].displayName attendees[*].self attendees[*].responseStatus attendees[*].optionalAttendee recurringEventId recurrence[*] conferenceData.videoEntryPoint.uri htmlLink created updated"
	const summary = "id sender toRecipients[*] ccRecipients[*] addressDisplayNames[*].displayName addressDisplayNames[*].emailAddress date internalDate labelIds[*] subject snippet"
	const draft = "id messageId threadId toRecipients[*] ccRecipients[*] bccRecipients[*] subject snippet plaintextBody htmlBody"
	const file = "id title mimeType parentId owner createdTime modifiedTime fileSize starred trashed viewUrl shortcutDetails.targetFileId shortcutDetails.targetMimeType"
	prefix := func(at, fields string) string {
		out := strings.Fields(fields)
		for i := range out {
			out[i] = at + out[i]
		}
		return strings.Join(out, " ")
	}
	for _, tc := range []struct {
		op                  kit.AnyOp
		input, tool, fields string
	}{
		{google.CalendarList, `{}`, "calendar/list_calendars", "calendars[*].id calendars[*].summary calendars[*].timeZone nextPageToken"},
		{google.EventList, `{"calendar":"primary","time_max":"2027-01-01T00:00:00Z"}`, "calendar/list_events", prefix("events[*].", event) + " nextPageToken"},
		{google.EventGet, `{"calendar":"primary","event":"` + fakes.CalendarStandup + `"}`, "calendar/get_event", event},
		{google.EventCreate, `{"calendar":"primary","summary":"Plan","start":"2026-03-02","end":"2026-03-03"}`, "calendar/create_event", event},
		{google.EventUpdate, `{"calendar":"primary","event":"` + fakes.CalendarHoliday + `","summary":"Away"}`, "calendar/update_event", event},
		{google.EventRespond, `{"calendar":"primary","event":"` + fakes.CalendarReview + `","response":"accepted","organizer":"partner@outside.example.net"}`, "calendar/respond_to_event", event},
		{google.MessageList, `{}`, "gmail/search_threads", prefix("threads[*].messages[*].", summary) + " threads[*].id threads[*].messageCount nextPageToken omittedContent.omittedReasonCounts[*].omittedCount"},
		{google.MessageSearch, `{"q":"code"}`, "gmail/search_threads", prefix("threads[*].messages[*].", summary) + " threads[*].id threads[*].messageCount nextPageToken omittedContent.omittedReasonCounts[*].omittedCount"},
		{google.MessageGet, `{"id":"` + fakes.GmailPlain + `"}`, "gmail/get_message", summary + " threadId plaintextBody htmlBody raw attachments[*].filename attachments[*].partId attachments[*].mimeType"},
		{google.ThreadGet, `{"id":"t` + fakes.GmailPlain + `"}`, "gmail/get_thread", prefix("messages[*].", summary) + " id messageCount"},
		{google.LabelList, `{}`, "gmail/list_labels", "labels[*].labelId labels[*].name labels[*].labelType"},
		{google.MessageList, `{"labels":["` + fakes.GmailUserLabel + `"]}`, "gmail/list_labels", "labels[*].labelId labels[*].name labels[*].labelType"},
		{google.DraftList, `{}`, "gmail/list_drafts", prefix("drafts[*].", draft) + " nextPageToken omittedContent.omittedReasonCounts[*].omittedCount"},
		{google.DraftGet, `{"id":"` + fakes.GmailDraftNotes + `"}`, "gmail/get_draft", draft + " raw"},
		{google.DraftRawGet, `{"id":"` + fakes.GmailDraftNotes + `"}`, "gmail/get_draft", "id messageId threadId raw"},
		{google.MessageLabelsUpdate, `{"id":"` + fakes.GmailPlain + `","add":["STARRED"]}`, "gmail/update_message_labels", "messageId labelIds[*]"},
		{google.MessageSend, `{"to":["ann@example.com"],"subject":"Hi","body":"x"}`, "gmail/send_message", "id threadId"},
		{google.DraftCreate, `{"to":["ann@example.com"],"subject":"Hi","body":"x"}`, "gmail/create_draft", "id messageId threadId"},
		{google.DraftUpdate, `{"id":"` + fakes.GmailDraftNotes + `","to":["ann@example.com"],"cc":["bob@example.com"],"bcc":["zoe@example.com"],"subject":"Hi","body":"x"}`, "gmail/update_draft", "id messageId threadId"},
		{google.DraftSend, `{"id":"` + fakes.GmailDraftNotes + `","version":"md5001","to":["ann@example.com"],"cc":["bob@example.com"],"bcc":["zoe@example.com"]}`, "gmail/send_message", "id threadId"},
		{google.FileSearch, `{}`, "drive/search_files", prefix("files[*].", file) + " nextPageToken"},
		{google.FileGet, `{"id":"` + fakes.DriveDocument + `"}`, "drive/get_file_metadata", file},
		{google.FileTextGet, `{"id":"` + fakes.DriveDocument + `"}`, "drive/read_file_content", "title fileContent"},
		{google.FileTextGet, `{"id":"` + fakes.DriveImage + `"}`, "drive/get_file_metadata", file},
	} {
		t.Run(tc.op.Definition().ID+"/"+tc.tool, func(t *testing.T) {
			for _, field := range strings.Fields(tc.fields) {
				for _, change := range []string{"removed", "another type"} {
					t.Run(field+"/"+change, func(t *testing.T) {
						e := newEnv(t, fakes.GoogleToken)
						changed := &changedGoogleOutput{t: t, ToolServer: fakes.GoogleTools{Env: e.fakes}, tool: tc.tool, field: field, remove: change == "removed"}
						e.b.Tools = changed
						ctx := e.ctx(tc.op)
						ctx.Tools, ctx.Unfiltered = true, true
						_, err := tc.op.Invoke(ctx, json.RawMessage(tc.input))
						if classOf(err) != string(problem.DefinitionChanged) {
							t.Errorf("changed output: %v, want definition_changed", err)
						}
						if slices.Contains(changed.called, tc.tool) {
							t.Errorf("called %s after its output changed", tc.tool)
						}
					})
				}
			}
		})
	}
}

type changedGoogleOutput struct {
	conformance.ToolServer
	t           *testing.T
	tool, field string
	remove      bool
	called      []string
}

func (s *changedGoogleOutput) ListTools(server string) []json.RawMessage {
	defs := s.ToolServer.ListTools(server)
	for i, raw := range defs {
		var tool map[string]any
		if err := json.Unmarshal(raw, &tool); err != nil {
			s.t.Fatal(err)
		}
		if server+"/"+tool["name"].(string) != s.tool {
			continue
		}
		root := tool["outputSchema"].(map[string]any)
		node := root
		parts := strings.Split(strings.ReplaceAll(s.field, "[*]", ".[*]"), ".")
		for n, part := range parts {
			if ref, ok := node["$ref"].(string); ok {
				node = root["$defs"].(map[string]any)[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any)
			}
			parent, key := node, "items"
			if part != "[*]" {
				parent, key = node["properties"].(map[string]any), part
			}
			child, ok := parent[key].(map[string]any)
			if !ok {
				s.t.Fatalf("fixture has no %s in %s", s.field, s.tool)
			}
			if n == len(parts)-1 {
				if s.remove {
					delete(parent, key)
				} else {
					parent[key] = map[string]any{"type": "null"}
				}
			} else {
				node = child
			}
		}
		b, err := json.Marshal(tool)
		if err != nil {
			s.t.Fatal(err)
		}
		defs[i] = b
	}
	return defs
}

func (s *changedGoogleOutput) CallTool(server, name string, args json.RawMessage) json.RawMessage {
	s.called = append(s.called, server+"/"+name)
	return s.ToolServer.CallTool(server, name, args)
}

func TestEventsByToolRefusesAnUnrepresentableDefaultRange(t *testing.T) {
	for _, tc := range []struct {
		name, end string
		refused   bool
	}{
		{"default end", "", true},
		{"explicit end", `,"time_max":"9999-02-01T00:00:00Z"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, fakes.GoogleToken)
			_, calls, err := e.byTool(google.EventList, `{"calendar":"primary","time_min":"9999-01-01T00:00:00Z"`+tc.end+`}`, false)
			if tc.refused {
				if classOf(err) != string(kit.ErrInvalidInput) || len(calls) != 0 {
					t.Fatalf("unrepresentable range: %v, calls %v", err, calls)
				}
			} else if err != nil || !slices.Equal(calls, []string{"list_events"}) {
				t.Fatalf("bounded range: %v, calls %v", err, calls)
			}
		})
	}
}

func TestCalendarToolsDoNotClaimUnsupportedFields(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	e.b.Tools = calendarExtraFields{fakes.GoogleTools{Env: e.fakes}}
	event, _, err := e.byTool(google.EventGet, `{"calendar":"primary","event":"`+fakes.CalendarStandup+`"}`, false)
	if err != nil || event.(google.Event).ETag != "" {
		t.Fatalf("unsupported event version: %+v, %v", event, err)
	}
	calendars, _, err := e.byTool(google.CalendarList, `{}`, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, calendar := range calendars.(kit.Page[google.Calendar]).Items {
		if calendar.Access != "" {
			t.Error("an unsupported access role was projected")
		}
	}
}

type calendarExtraFields struct{ conformance.ToolServer }

func (s calendarExtraFields) CallTool(server, name string, args json.RawMessage) json.RawMessage {
	raw := s.ToolServer.CallTool(server, name, args)
	var response struct {
		Result struct {
			Structured map[string]any `json:"structuredContent"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &response) != nil {
		return raw
	}
	out := response.Result.Structured
	if name == "get_event" {
		out["etag"] = "unadvertised-version"
	}
	if name == "list_calendars" {
		for _, calendar := range out["calendars"].([]any) {
			calendar.(map[string]any)["accessRole"] = "owner"
		}
	}
	b, _ := json.Marshal(response)
	return b
}
