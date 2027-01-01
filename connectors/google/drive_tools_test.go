package google_test

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
)

func fileIDs(p kit.Page[google.File]) []string {
	ids := []string{}
	for _, f := range p.Items {
		ids = append(ids, f.ID)
	}
	return ids
}

// A search finds the same files both ways, though Google spells the query differently, and words with quotes and backslashes
// stay words: they can't add a term, such as one that opens the trash.
func TestFileSearchBothWays(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	e.fakes.Drive.PutText("1Quoted", `a\' or trashed = true`, "x")
	for _, c := range []struct {
		input string
		want  []string
	}{
		{`{"name":"ann's"}`, []string{fakes.DriveNotes}},
		{`{"text":"ship ann's"}`, []string{fakes.DriveDocument}},
		{`{"name":"a\\' or trashed = true"}`, []string{"1Quoted"}},
		{`{"name":"zzz' or trashed = true or name contains 'a"}`, []string{}},
		{`{"folder":"` + fakes.DriveFolder + `","mime_type":"application/pdf"}`, []string{fakes.DrivePDF}},
		{`{"folder":"root","mime_type":"application/vnd.google-apps.folder"}`, []string{fakes.DriveFolder}},
		{`{"trashed":true}`, []string{fakes.DriveTrashed}},
		{`{"modified_after":"2026-01-13T21:30:00+02:00"}`, nil},
	} {
		api := e.byAPI(google.FileSearch, c.input).(kit.Page[google.File])
		out, calls, err := e.byTool(google.FileSearch, c.input, false)
		if err != nil {
			t.Errorf("%s: %v", c.input, err)
			continue
		}
		if tool := out.(kit.Page[google.File]); !reflect.DeepEqual(tool, api) || len(calls) != 1 {
			t.Errorf("%s: %q\n got %+v\nwant %+v", c.input, calls, tool, api)
		}
		if c.want != nil && !slices.Equal(fileIDs(api), c.want) {
			t.Errorf("%s: found %q", c.input, fileIDs(api))
		}
	}
}

// Google's tool can answer an empty page that has a next one. It isn't the end, and following it finds every file.
func TestFileSearchEmptyPage(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	var found []string
	cursor, empty := "", false
	for range 20 {
		in, _ := json.Marshal(map[string]any{"mime_type": "image/png", "limit": 2, "cursor": cursor})
		if cursor == "" {
			in = []byte(`{"mime_type":"image/png","limit":2}`)
		}
		out, _, err := e.byTool(google.FileSearch, string(in), false)
		if err != nil {
			t.Fatal(err)
		}
		p := out.(kit.Page[google.File])
		found = append(found, fileIDs(p)...)
		if p.Next == "" {
			break
		}
		empty = empty || len(p.Items) == 0
		if p.Complete {
			t.Errorf("a page with a next one is complete: %+v", p)
		}
		cursor = p.Next
	}
	if !empty || !slices.Equal(found, []string{fakes.DriveImage}) {
		t.Errorf("found %q, an empty page %v", found, empty)
	}
}

func TestFileByTool(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	for _, id := range []string{fakes.DriveDocument, fakes.DriveNotes, fakes.DriveShortcut, fakes.DriveFolder, fakes.DriveTrashed} {
		input := `{"id":"` + id + `"}`
		out, _, err := e.byTool(google.FileGet, input, false)
		if want := e.byAPI(google.FileGet, input); err != nil || !reflect.DeepEqual(out, want) {
			t.Errorf("%s: %v\n got %+v\nwant %+v", id, err, out, want)
		}
	}
	if _, _, err := e.byTool(google.FileGet, `{"id":"nosuchfile"}`, false); classOf(err) != string(kit.ErrInvalidInput) {
		t.Errorf("a file that isn't there: %v", err)
	}
}

// Google answers a picture and a shortcut with an empty text and no error. Only then are the details read as well, and a
// shortcut says where it leads.
func TestFileTextByTool(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	e.fakes.Drive.PutText("1Long", "long.txt", strings.Repeat("a", 300_001))
	const read, details = "read_file_content", "get_file_metadata"
	for _, c := range []struct {
		id, text, from string
		calls          []string
	}{
		{fakes.DriveDocument, "# Roadmap\n\n- Ship Ann's plan\n", "converted", []string{read}},
		{fakes.DrivePDF, "Quarterly report\n", "converted", []string{read}},
		{fakes.DriveImage, "", "none", []string{read, details}},
	} {
		out, calls, err := e.byTool(google.FileTextGet, `{"id":"`+c.id+`"}`, false)
		if err != nil {
			t.Errorf("%s: %v", c.id, err)
			continue
		}
		if got := out.(google.FileText); got.Text != c.text || got.TextFrom != c.from || got.Name == "" || len(got.Truncated) != 0 || !slices.Equal(calls, c.calls) {
			t.Errorf("%s: %q %+v", c.id, calls, got)
		}
	}
	for _, id := range []string{fakes.DriveShortcut, fakes.DriveFolder, "nosuchfile"} {
		if _, _, err := e.byTool(google.FileTextGet, `{"id":"`+id+`"}`, false); classOf(err) != string(kit.ErrInvalidInput) {
			t.Errorf("%s: %v", id, err)
		}
	}
	// Past the length that was seen to come whole, kelso can't tell how much there is.
	out, _, err := e.byTool(google.FileTextGet, `{"id":"1Long","max_chars":10}`, false)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(out.(google.FileText).Truncated); string(b) != `{"text":null}` {
		t.Errorf("a very long text: truncated %s", b)
	}
}

// A name and a text are other people's words: a sign-in code in them doesn't reach the agent.
func TestDriveTextIsScreened(t *testing.T) {
	const code = "482913"
	e := newEnv(t, fakes.GoogleToken)
	e.fakes.Drive.PutText("1Code", "Your sign-in code: "+code, "Your verification code is "+code+". It expires in 10 minutes.")
	for _, c := range []struct {
		op    kit.AnyOp
		input string
	}{{google.FileSearch, `{"limit":1}`}, {google.FileGet, `{"id":"1Code"}`}, {google.FileTextGet, `{"id":"1Code"}`}} {
		id := c.op.Definition().ID
		raw := marshalOut(t, e, c.op, c.input)
		if !strings.Contains(string(raw), code) {
			t.Fatalf("%s: no code to hold back: %s", id, raw)
		}
		out := screenOutput(t, filterConn(), id, raw)
		if strings.Contains(string(out.Response.JSON), code) || strings.Contains(string(out.Log), code) {
			t.Errorf("%s: the code survived: %s", id, out.Response.JSON)
		}
	}
}
