package google_test

import (
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
)

// A draft that an agent saved by Google's tools can be changed again, as often as it likes, and its web addresses stay the ones it
// wrote: Google adds an HTML form to every text and leads each address through google.com, once more at each write.
func TestAnAgentChangesItsOwnDraft(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	const text = "See https://example.com/a?b=1&c=50%25+x#top, or ask.\\nAnn  & Bob <b>"
	mail := `"to":["ann@example.com"],"subject":"Plan","body":"` + text + `"`
	thread := "t" + fakes.GmailPlain
	for name, more := range map[string]string{"a draft": "", "a reply": `,"thread_id":"` + thread + `"`} {
		out, _, err := e.byTool(google.DraftCreate, `{`+mail+more+`}`, false)
		if err != nil {
			t.Fatal(err)
		}
		id := out.(google.DraftSaved).ID
		for range 2 {
			change := `{"id":"` + id + `",` + mail + more + `}`
			pv, err := e.previewByTool(google.DraftUpdate, change)
			if err != nil || strings.Contains(notes(pv), "is refused:") || !strings.Contains(notes(pv), "through google.com") ||
				strings.Contains(notes(pv), "stays below the text shown") != (more != "") {
				t.Errorf("%s: preview %q, %v", name, notes(pv), err)
			}
			if _, _, err := e.byTool(google.DraftUpdate, change, false); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			got, _, err := e.byTool(google.DraftRawGet, `{"id":"`+id+`"}`, false)
			d, _ := got.(google.Draft)
			if err != nil || d.Body != strings.ReplaceAll(text, `\n`, "\n") || d.Formatted || d.Quoted != (more != "") {
				t.Errorf("%s: %+v, %v", name, d, err)
			}
		}
		if got, _, err := e.byTool(google.DraftGet, `{"id":"`+id+`","fields":"minimal"}`, false); err != nil || strings.Contains(got.(google.Draft).Snippet, "google.com") {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		// A program sends the draft as it is, so it sees Google's address, and what is quoted below.
		d := e.byAPI(google.DraftGet, `{"id":"`+id+`"}`).(google.Draft)
		if !strings.Contains(d.Body, "https://www.google.com/url?q=https://example.com/a?b%3D1") || strings.Contains(d.Body, "q=https://www.google.com") {
			t.Errorf("%s: by the API %q", name, d.Body)
		}
		if _, err := google.DraftUpdate.Invoke(e.ctx(google.DraftUpdate), []byte(`{"id":"`+id+`",`+mail+`}`)); (err == nil) != (more == "") {
			t.Errorf("%s: changed by the API: %v", name, err)
		}
	}
	pv, err := e.previewByTool(google.DraftUpdate, `{"id":"`+fakes.GmailDraftNotes+`","to":["ann@example.com"],"subject":"Plan","body":"No address here. None."}`)
	if err != nil || strings.Contains(notes(pv), "google.com") {
		t.Errorf("a text without an address: %q, %v", notes(pv), err)
	}
}

// Only the form that Google's tools write counts as a plain text. Anything a person added, or an HTML form that says something
// other than the text beside it, is still kept from being replaced.
func TestOtherHTMLIsNotReplaced(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	draft := func(plain, form string) string {
		return "To: ann@example.com\r\nSubject: Plan\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n" +
			"--b\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + plain + "\r\n--b\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n" + form + "\r\n--b--\r\n"
	}
	const open, end = `<html><body><div dir="auto">`, `</div></body></html>`
	for name, c := range map[string]struct {
		raw  string
		fine bool
	}{
		"Google's form":     {draft("See the plan.", open+"See<br/>the plan."+end), true},
		"bold words":        {draft("See the plan.", open+"See <b>the</b> plan."+end), false},
		"other words":       {draft("See the plan.", open+"See another plan."+end), false},
		"more below":        {draft("See the plan.", open+"See the plan.</div><p>And this.</p></body></html>"), false},
		"Gmail's own form":  {draft("See the plan.", `<div dir="ltr">See the plan.</div>`), false},
		"an inline picture": {draft("See the plan.", open+`See the plan.<img src="cid:a">`+end), false},
	} {
		id, _ := e.fakes.Gmail.PutDraft(c.raw)
		_, _, err := e.byTool(google.DraftUpdate, `{"id":"`+id+`","to":["ann@example.com"],"subject":"Plan","body":"x"}`, false)
		if c.fine && err != nil || !c.fine && classOf(err) != string(kit.ErrConflict) {
			t.Errorf("%s: %v", name, err)
		}
		if d, _, err := e.byTool(google.DraftGet, `{"id":"`+id+`"}`, false); err != nil || d.(google.Draft).Formatted == c.fine {
			t.Errorf("%s: read as %+v, %v", name, d, err)
		}
	}
}

// An address of Google's whose target isn't a plain web address stays as it is: the reader must see what it is.
func TestOnlyWebAddressesAreGivenBack(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	const link, tail = "https://www.google.com/url?q=", "&source=gmail&ust=1798980014028000&sa=E"
	for target, want := range map[string]string{
		"https://example.com/p": "https://example.com/p", "http://example.com/a%2520b": "http://example.com/a%20b",
		"javascript:alert(1)": "", "https://example.com/%0Ato": "", "https://example.com/%20x": "", "https://example.com/%zz": "",
	} {
		id, _ := e.fakes.Gmail.PutDraft("To: ann@example.com\r\nSubject: Plan\r\n\r\n" + link + target + tail + "\r\n")
		if want == "" {
			want = link + target + tail
		}
		if d, _, err := e.byTool(google.DraftGet, `{"id":"`+id+`"}`, false); err != nil || d.(google.Draft).Body != want {
			t.Errorf("%s: %+v, %v", target, d, err)
		}
	}
}
