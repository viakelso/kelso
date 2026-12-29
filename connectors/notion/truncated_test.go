package notion_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/pkg/manifest"
)

const (
	truncPage = "11111111-1111-4111-8111-111111111111"
	truncDisc = "22222222-2222-4222-8222-222222222222"
)

// endlessComments answers the page check and then pages of comments that never end, one of the discussion each,
// recording the start_cursor of each comments request.
type endlessComments struct {
	pages   int
	cursors []string
}

func (e *endlessComments) RoundTrip(r *http.Request) (*http.Response, error) {
	body := `{"object":"page","id":"` + truncPage + `","parent":{"type":"workspace","workspace":true}}`
	if strings.HasSuffix(r.URL.Path, "/comments") {
		e.pages++
		e.cursors = append(e.cursors, r.URL.Query().Get("start_cursor"))
		body = `{"object":"list","results":[{"object":"comment","id":"33333333-3333-4333-8333-33333333333` + string(rune('0'+e.pages%10)) +
			`","parent":{"type":"page_id","page_id":"` + truncPage + `"},"discussion_id":"` + truncDisc +
			`","rich_text":[]}],"has_more":true,"next_cursor":"c` + string(rune('0'+e.pages%10)) + `"}`
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// notion.discussion.get reads at most 7 requests of comments a call: when the page has more, next reads on (complete
// false), and a discussion none of whose comments are among them is an empty page with a cursor, never not_found.
func TestDiscussionTruncated(t *testing.T) {
	m := loadManifest(t)
	var op manifest.Op
	for _, o := range m.Ops {
		if o.ID == "notion.discussion.get" {
			op = o
		}
	}
	rt := &endlessComments{}
	b := &conformance.Backend{Client: &http.Client{Transport: rt}, Credential: "secret_test"}
	ctx := conformance.NewCtx(t.Context(), m, op, kit.Connection{ID: "con_n", Connector: "notion"}, b, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	ctx.Ops = notion.Connector().Ops
	out, err := notion.DiscussionGet.Invoke(ctx, json.RawMessage(`{"page":"`+truncPage+`","discussion":"`+truncDisc+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	d := out.(notion.Discussion)
	if d.Complete || d.Next == "" || len(d.Items) != 7 || rt.pages != 7 {
		t.Errorf("%d items of %d pages, complete %v next %q", len(d.Items), rt.pages, d.Complete, d.Next)
	}
	// The next call reads on from where the first stopped: its first request sends the service's cursor.
	out, err = notion.DiscussionGet.Invoke(ctx, json.RawMessage(`{"page":"`+truncPage+`","discussion":"`+truncDisc+`","cursor":`+strconv.Quote(d.Next)+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if d := out.(notion.Discussion); len(d.Items) != 7 || len(rt.cursors) != 14 || rt.cursors[0] != "" || rt.cursors[7] != "c7" {
		t.Errorf("second call: %d items, cursors sent %q", len(d.Items), rt.cursors)
	}
	other := "44444444-4444-4444-8444-444444444444"
	out, err = notion.DiscussionGet.Invoke(ctx, json.RawMessage(`{"page":"`+truncPage+`","discussion":"`+other+`"}`))
	if err != nil {
		t.Fatalf("a discussion past the comments read: %v", err)
	}
	if d := out.(notion.Discussion); d.Complete || d.Next == "" || len(d.Items) != 0 {
		t.Errorf("a discussion past the comments read: %+v", d)
	}
}

// pageAnswer answers every request with one page.
type pageAnswer string

func (p pageAnswer) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(string(p))), Request: r}, nil
}

// A page read carries at most 25 references of a relation or people property, and 25 page or person mentions of a
// title or rich text: a relation Notion marks has_more, a people list at 25 and a text with 25 such mentions are
// named in the property's truncated with null; shorter ones (and other mentions, such as dates) name nothing.
func TestPagePropertiesTruncated(t *testing.T) {
	m := loadManifest(t)
	var op manifest.Op
	for _, o := range m.Ops {
		if o.ID == "notion.page.get" {
			op = o
		}
	}
	users := func(n int) string {
		var us []string
		for i := range n {
			us = append(us, `{"object":"user","id":"44444444-4444-4444-8444-4444444444`+string(rune('a'+i/10))+string(rune('0'+i%10))+`"}`)
		}
		return `[` + strings.Join(us, ",") + `]`
	}
	ref := `{"id":"55555555-5555-4555-8555-555555555555"}`
	mentions := func(n int) string {
		var ms []string
		for range n {
			ms = append(ms, `{"type":"mention","plain_text":"@x","mention":{"type":"user"}}`)
		}
		ms = append(ms, `{"type":"text","plain_text":" and"}`, `{"type":"mention","plain_text":"d","mention":{"type":"date"}}`)
		return `[` + strings.Join(ms, ",") + `]`
	}
	page := `{"object":"page","id":"` + truncPage + `","parent":{"type":"workspace","workspace":true},"properties":{` +
		`"Linked":{"id":"a","type":"relation","relation":[` + ref + `],"has_more":true},` +
		`"Related":{"id":"b","type":"relation","relation":[` + ref + `],"has_more":false},` +
		`"Team":{"id":"c","type":"people","people":` + users(25) + `},` +
		`"Owner":{"id":"d","type":"people","people":` + users(24) + `},` +
		`"Name":{"id":"title","type":"title","title":` + mentions(25) + `},` +
		`"Notes":{"id":"e","type":"rich_text","rich_text":` + mentions(25) + `},` +
		`"Summary":{"id":"f","type":"rich_text","rich_text":` + mentions(24) + `}}}`
	b := &conformance.Backend{Client: &http.Client{Transport: pageAnswer(page)}, Credential: "secret_test"}
	ctx := conformance.NewCtx(t.Context(), m, op, kit.Connection{ID: "con_n", Connector: "notion"}, b, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	out, err := notion.PageGet.Invoke(ctx, json.RawMessage(`{"page":"`+truncPage+`","fields":"standard"}`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"Linked": "relations", "Team": "people", "Name": "text", "Notes": "text"}
	props := out.(notion.Page).Properties
	if len(props) != 7 {
		t.Fatalf("%+v", props)
	}
	for _, p := range props {
		v, cut := p.Truncated[want[p.Name]]
		if want[p.Name] == "" && p.Truncated != nil || want[p.Name] != "" && (!cut || v != nil || len(p.Truncated) != 1) {
			t.Errorf("%s: truncated %v", p.Name, p.Truncated)
		}
	}
}

// A reply whose discussion is past the comments its check reads is refused as a conflict, not not_found: the
// discussion may be there, the check didn't reach it.
func TestReplyBeyondCheck(t *testing.T) {
	m := loadManifest(t)
	var op manifest.Op
	for _, o := range m.Ops {
		if o.ID == "notion.comment.create" {
			op = o
		}
	}
	b := &conformance.Backend{Client: &http.Client{Transport: &endlessComments{}}, Credential: "secret_test"}
	ctx := conformance.NewCtx(t.Context(), m, op, kit.Connection{ID: "con_n", Connector: "notion"}, b, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	ctx.Ops = notion.Connector().Ops
	_, err := notion.CommentCreate.Invoke(ctx, json.RawMessage(`{"page":"`+truncPage+`","discussion":"44444444-4444-4444-8444-444444444444","body":"hi"}`))
	var ce *kit.CallError
	if !errors.As(err, &ce) || ce.Code != problem.Conflict {
		t.Fatalf("got %v, want conflict", err)
	}
}
