package google_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
)

const draftWithFile = "To: ann@example.com\r\nSubject: Plan\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
	"--b\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nSee the plan.\r\n" +
	"--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=plan.pdf\r\n\r\n%PDF-1.7\r\n--b--\r\n"

// A draft that Google shows whole reads as by the API. Of one with an attachment no field of Google's says so, only the refusal
// of the raw form: the answer has the text and says that the rest is unknown, and the form that is sent is refused.
func TestDraftByTool(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	file, _ := e.fakes.Gmail.PutDraft(draftWithFile)
	for _, c := range []struct {
		name, input string
		calls       []string
		missing     bool
	}{
		{"whole", `{"id":"` + fakes.GmailDraftReply + `"}`, []string{"get_draft RAW"}, false},
		{"without the text", `{"id":"` + fakes.GmailDraftReply + `","fields":"minimal"}`, []string{"get_draft MINIMAL"}, true},
		{"with an attachment", `{"id":"` + file + `"}`, []string{"get_draft RAW", "get_draft FULL_CONTENT"}, true},
	} {
		out, calls, err := e.byTool(google.DraftGet, c.input, false)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		got, want := out.(google.Draft), e.byAPI(google.DraftGet, c.input).(google.Draft)
		if c.missing {
			want.DetailsMissing, want.InReplyTo, want.Attachments = true, "", nil
		}
		if !reflect.DeepEqual(got, want) || !slices.Equal(calls, c.calls) {
			t.Errorf("%s: %q\n got %+v\nwant %+v", c.name, calls, got, want)
		}
	}
	if _, calls, err := e.byTool(google.DraftRawGet, `{"id":"`+file+`"}`, false); classOf(err) != string(kit.ErrConflict) || len(calls) != 1 {
		t.Errorf("the raw form of a draft with an attachment: %q, %v", calls, err)
	}
	// A limit looks like a refusal too, and says nothing about the draft.
	e.b.Tools = answering{fakes.GoogleTools{Env: e.fakes}, `"RAW"`, `{"result":{"isError":true,"content":[{"type":"text","text":"Quota exceeded"}]}}`}
	for _, op := range []kit.AnyOp{google.DraftGet, google.DraftRawGet} {
		if _, calls, err := e.byTool(op, `{"id":"`+file+`"}`, false); classOf(err) != string(kit.ErrInvalidInput) || len(calls) != 1 {
			t.Errorf("%s at a limit: %q, %v", op.Definition().ID, calls, err)
		}
	}
}

// One call lists a page of drafts, where the API needs one for each.
func TestDraftListByTool(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	out, calls, err := e.byTool(google.DraftList, `{"limit":1}`, false)
	if err != nil {
		t.Fatal(err)
	}
	first := out.(kit.Page[google.DraftSummary])
	if len(calls) != 1 || len(first.Items) != 1 || first.Complete || first.Next == "" {
		t.Fatalf("%q, %+v", calls, first)
	}
	out, _, err = e.byTool(google.DraftList, `{"limit":1,"cursor":"`+first.Next+`"}`, false)
	if err != nil {
		t.Fatal(err)
	}
	second := out.(kit.Page[google.DraftSummary])
	got := append(first.Items, second.Items...)
	want := e.byAPI(google.DraftList, `{}`).(kit.Page[google.DraftSummary]).Items
	for i := range want { // the tools give a draft's addresses without names
		for _, l := range [][]google.Mailbox{want[i].To, want[i].Cc, want[i].Bcc} {
			for j := range l {
				l[j].Name = ""
			}
		}
	}
	if !second.Complete || !reflect.DeepEqual(got, want) {
		t.Errorf("\n got %+v\nwant %+v", got, want)
	}
	// A draft without its message's id is listed without a version, never with an empty one that a send would take.
	e.b.Tools = answering{fakes.GoogleTools{Env: e.fakes}, "list_drafts", `{"result":{"structuredContent":{"drafts":[{"id":"r1","subject":"x"},{"id":"no id"}],` +
		`"omittedContent":{"omittedReasonCounts":[{"omittedCount":2}]}}}}`}
	out, _, err = e.byTool(google.DraftList, `{}`, false)
	if p := out.(kit.Page[google.DraftSummary]); err != nil || len(p.Items) != 1 || p.Items[0].Version != "" || p.Complete {
		t.Errorf("%+v, %v", out, err)
	}
}

// Labels and the trash change by Google's tools as by the API, after the same read that screens the message.
func TestLabelsAndTrashByTool(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	labels := func() []string {
		return e.byAPI(google.MessageGet, `{"id":"`+fakes.GmailPlain+`"}`).(google.Message).Labels
	}
	for _, c := range []struct {
		op          kit.AnyOp
		input, tool string
		label       string
		has, said   bool
	}{
		{google.MessageLabelsUpdate, `,"add":["STARRED"]`, "update_message_labels", "STARRED", true, true},
		{google.MessageLabelsUpdate, `,"remove":["STARRED"]`, "update_message_labels", "STARRED", false, true},
		{google.MessageTrash, ``, "trash_message", "TRASH", true, false},
		{google.MessageUntrash, ``, "untrash_message", "TRASH", false, false},
	} {
		id := c.op.Definition().ID
		out, calls, err := e.byTool(c.op, `{"id":"`+fakes.GmailPlain+`"`+c.input+`}`, false)
		if err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		if calls[len(calls)-1] != c.tool {
			t.Errorf("%s: called %q", id, calls)
		}
		now, got := labels(), out.(google.LabelsUpdated)
		if slices.Contains(now, c.label) != c.has {
			t.Errorf("%s: the message has %q", id, now)
		}
		if _, unknown := got.Truncated["labels"]; got.ID != fakes.GmailPlain || got.ThreadID == "" || unknown == c.said || c.said && !slices.Equal(got.Labels, now) {
			t.Errorf("%s: %+v, the message has %q", id, got, now)
		}
		_, calls, err = e.byTool(c.op, `{"id":"nosuchmessage"`+c.input+`}`, false)
		if err == nil || slices.ContainsFunc(calls, func(s string) bool { return strings.Contains(s, c.tool) }) {
			t.Errorf("%s of no message: %q, %v", id, calls, err)
		}
	}
}
