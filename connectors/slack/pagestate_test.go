package slack_test

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"

	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/slack"
)

func reasons(out map[string]any) string {
	r, _ := out["incomplete"].([]any)
	parts := make([]string, len(r))
	for i, x := range r {
		parts[i] = `"` + x.(string) + `"`
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func omitted(out map[string]any) float64 {
	n, _ := out["omitted"].(float64)
	return n
}

const match = `{"channel":{"id":"C0KELSO01"},"ts":"1768469000.000100","user":"U0KELSO01","text":"budget","permalink":"https://x.slack.com/archives/C0KELSO01/p1768469000000100"}`

// Slack's search pages by cursormark (cursor=*, then next_cursor), so a search reads past page 100, Slack's bound
// on page numbers, to its last page, which is complete; a first page that counts more pages but brings no cursor says
// service_cap; a match without a usable conversation or ts is withheld and counted; matches outside the asked
// conversation are withheld without a count.
func TestSearchPagesSayWhy(t *testing.T) {
	m := loadManifest(t)
	search := func(matches string, page, pages int) string {
		return `{"ok":true,"messages":{"total":9000,"matches":[` + matches + `],"paging":{"page":` + strconv.Itoa(page) +
			`,"pages":` + strconv.Itoa(pages) + `}}}`
	}
	const last = 120
	w := newWorld(t, fakes.SlackUserViewToken)
	w.b = &conformance.Backend{Client: &http.Client{Transport: roundTrip(func(r *http.Request) string {
		q := r.URL.Query()
		if q.Has("page") {
			return `{"ok":false,"error":"page_numbers_used"}`
		}
		n := 1
		if c := q.Get("cursor"); c != "*" {
			n, _ = strconv.Atoi(strings.TrimPrefix(c, "mark:"))
		}
		next := ""
		if n < last {
			next = "mark:" + strconv.Itoa(n+1)
		}
		return strings.TrimSuffix(search(match, 1, 1), "}") + `,"response_metadata":{"next_cursor":"` + next + `"}}`
	})}, Credential: fakes.SlackUserViewToken, Variant: "token"}
	input := `{"text":"budget"}`
	var out map[string]any
	for page := 1; page <= last; page++ {
		var err error
		if out, _, err = w.invoke("slack.search.messages", input); err != nil {
			t.Fatalf("page %d: %v", page, err)
		}
		if page < last {
			if out["next"] == nil || out["incomplete"] != nil {
				t.Fatalf("page %d: %v", page, out)
			}
			input = `{"text":"budget","cursor":"` + out["next"].(string) + `"}`
		}
	}
	if out["complete"] != true || out["next"] != nil || out["incomplete"] != nil {
		t.Errorf("page %d of %d: %v", last, last, out)
	}
	out, err := conformance.InvokeCanned(t, slack.Connector(), m, conformance.CannedConn{}, "slack.search.messages", `{"text":"budget"}`,
		conformance.Canned{"/search.messages": search(match, 1, 3)})
	if err != nil || out["complete"] != false || out["next"] != nil || reasons(out) != `["service_cap"]` {
		t.Errorf("more pages without a cursor: %v %v", err, out)
	}
	bad := `{"channel":{"id":"nope"},"ts":"1768469000.000200","text":"budget"}`
	out, err = conformance.InvokeCanned(t, slack.Connector(), m, conformance.CannedConn{}, "slack.search.messages", `{"text":"budget"}`,
		conformance.Canned{"/search.messages": search(match+","+bad, 1, 1)})
	if err != nil || out["complete"] != false || reasons(out) != `["withheld"]` || omitted(out) != 1 {
		t.Errorf("an unusable match: %v %v", err, out)
	}
	other := strings.ReplaceAll(match, "C0KELSO01", "C0KELSO02")
	out, err = conformance.InvokeCanned(t, slack.Connector(), m, conformance.CannedConn{}, "slack.search.messages", `{"text":"budget","channel":"C0KELSO01"}`,
		conformance.Canned{"/search.messages": search(match+","+other, 1, 1)})
	if err != nil || out["complete"] != false || reasons(out) != `["withheld"]` || out["omitted"] != nil || out["filtered"] != true || out["total"] != float64(0) {
		t.Errorf("filtered: %v %v", err, out)
	}
}

// roundTrip answers every request with the JSON body answer gives.
type roundTrip func(r *http.Request) string

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(f(r))), Request: r}, nil
}

// Reactions on files and thread answers of another thread are withheld; a direct conversation the listing can't
// page to (partial) says service_cap.
func TestUserViewPagesSayWhy(t *testing.T) {
	m := loadManifest(t)
	out, err := conformance.InvokeCanned(t, slack.Connector(), m, conformance.CannedConn{}, "slack.reaction.list", `{}`, conformance.Canned{"/reactions.list": `{"ok":true,"items":[` +
		`{"type":"message","channel":"C0KELSO01","message":{"ts":"1768469000.000100","text":"x","reactions":[]}},{"type":"file","file":{"id":"F1"}}]}`})
	if err != nil || out["complete"] != false || reasons(out) != `["withheld"]` || omitted(out) != 1 {
		t.Errorf("reactions: %v %v", err, out)
	}
	out, err = conformance.InvokeCanned(t, slack.Connector(), m, conformance.CannedConn{}, "slack.thread.get", `{"channel":"C0KELSO01","ts":"1768469000.000100"}`,
		conformance.Canned{"/conversations.replies": `{"ok":true,"messages":[{"ts":"1768469000.000100","thread_ts":"1768469000.000100","text":"p"},` +
			`{"ts":"1768469000.000300","thread_ts":"1768469000.000200","text":"other"}]}`})
	if err != nil || out["complete"] != false || reasons(out) != `["withheld"]` || omitted(out) != 1 || len(out["items"].([]any)) != 1 {
		t.Errorf("thread: %v %v", err, out)
	}
	out, err = conformance.InvokeCanned(t, slack.Connector(), m, conformance.CannedConn{}, "slack.dm.message.list", `{"oldest":"1768469000.000000"}`, conformance.Canned{
		"/conversations.list":    `{"ok":true,"channels":[{"id":"D0KELSO01"}]}`,
		"/conversations.history": `{"ok":true,"has_more":true,"messages":[{"ts":"bad","text":"x"}]}`})
	if err != nil || out["complete"] != false || out["next"] != nil || reasons(out) != `["withheld","service_cap"]` || omitted(out) != 1 {
		t.Errorf("partial: %v %v", err, out)
	}
	if p, _ := out["partial"].([]any); len(p) != 1 {
		t.Errorf("partial: %v", out)
	}
}
