package httpapi_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

func subsWorld(t *testing.T) (*world, *fakes.Subscriptions) {
	t.Helper()
	subs := &fakes.Subscriptions{}
	w := newWorld(t, func(c *httpapi.Config) { c.Subscriptions = subs })
	return w, subs
}

func TestSubscriptionLifecycle(t *testing.T) {
	w, subs := subsWorld(t)
	p := w.principal(core.ScopeEventsRead)
	r := w.send(p, http.MethodPost, "/v1/subscriptions", map[string]any{"name": "board",
		"system_types": []string{"approval.requested"}, "ttl_s": 7200})
	var sub struct {
		ID          string   `json:"id"`
		Name        string   `json:"name"`
		TTL         int      `json:"ttl_s"`
		Content     string   `json:"content"`
		SystemTypes []string `json:"system_types"`
	}
	if r.code != http.StatusCreated {
		t.Fatalf("create: %d %s", r.code, r.body)
	}
	r.json(&sub)
	if sub.Name != "board" || sub.TTL != 7200 || sub.Content != "full" || len(sub.SystemTypes) != 1 {
		t.Fatalf("created %s", r.body)
	}
	if r := w.send(p, http.MethodPost, "/v1/subscriptions", map[string]any{"ttl_s": 0}); r.code != http.StatusBadRequest {
		t.Fatalf("ttl 0: %d %s", r.code, r.body)
	}
	if r := w.send(p, http.MethodGet, "/v1/subscriptions/"+sub.ID, nil); r.code != http.StatusOK {
		t.Fatalf("get: %d %s", r.code, r.body)
	}
	if r := w.send(p, http.MethodPatch, "/v1/subscriptions/"+sub.ID, map[string]any{"name": "b2"}); r.code != http.StatusOK ||
		!strings.Contains(string(r.body), `"b2"`) {
		t.Fatalf("patch: %d %s", r.code, r.body)
	}
	r = w.send(p, http.MethodGet, "/v1/subscriptions", nil)
	var page struct {
		Items    []map[string]any `json:"items"`
		Complete bool             `json:"complete"`
	}
	r.json(&page)
	if r.code != http.StatusOK || len(page.Items) != 1 || !page.Complete {
		t.Fatalf("list: %d %s", r.code, r.body)
	}

	// Events come back byte for byte, numbers included.
	body := `{"id":"evt_aaaaaaaaaaaaaaaaaaaaaaaaaa","type":"issue.updated","time":"2026-12-06T09:00:00Z","item":{"n":12345678901234567890}}`
	if err := subs.Enqueue(context.Background(), nil, w.wsp, core.SubscriptionID(sub.ID),
		[]core.QueuedEvent{{ID: "evt_aaaaaaaaaaaaaaaaaaaaaaaaaa", Type: "issue.updated", Body: json.RawMessage(body)}}); err != nil {
		t.Fatal(err)
	}
	r = w.send(p, http.MethodGet, "/v1/subscriptions/"+sub.ID+"/events?limit=10", nil)
	if r.code != http.StatusOK || !strings.Contains(string(r.body), `12345678901234567890`) ||
		!strings.Contains(string(r.body), `"cursor":"cur_`) || !strings.Contains(string(r.body), `"more":false`) {
		t.Fatalf("events: %d %s", r.code, r.body)
	}
	if strings.Contains(string(r.body), "held_back") {
		t.Errorf("nothing is held back: %s", r.body)
	}
	subs.HeldBack = []core.HeldBack{{Source: "src_a", Code: problem.ProviderRule, Detail: `"Demo" says so`}}
	var heldPage gen.EventPage
	w.send(p, http.MethodGet, "/v1/subscriptions/"+sub.ID+"/events", nil).json(&heldPage)
	if h := heldPage.HeldBack; h == nil || !slices.Equal(*h, []gen.EventsHeldBack{{Source: "src_a", Code: "provider_rule", Detail: `"Demo" says so`}}) {
		t.Errorf("held back: %+v", h)
	}
	subs.HeldBack = nil
	var ev struct {
		Cursor string `json:"cursor"`
	}
	r.json(&ev)
	for _, q := range []string{"limit=0", "limit=501", "wait=-1", "wait=61"} {
		if r := w.send(p, http.MethodGet, "/v1/subscriptions/"+sub.ID+"/events?"+q, nil); r.code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", q, r.code, r.body)
		}
	}
	if r := w.send(p, http.MethodPost, "/v1/subscriptions/"+sub.ID+"/ack", map[string]any{"cursor": ""}); r.code != http.StatusBadRequest {
		t.Fatalf("ack without a cursor: %d %s", r.code, r.body)
	}
	if r := w.send(p, http.MethodPost, "/v1/subscriptions/"+sub.ID+"/ack", map[string]any{"cursor": "cur_forged"}); r.code != http.StatusGone ||
		r.problem()["code"] != "cursor_invalid" {
		t.Fatalf("forged cursor: %d %s", r.code, r.body)
	}
	if r := w.send(p, http.MethodPost, "/v1/subscriptions/"+sub.ID+"/ack", map[string]any{"cursor": ev.Cursor}); r.code != http.StatusNoContent {
		t.Fatalf("ack: %d %s", r.code, r.body)
	}
	if r := w.send(p, http.MethodGet, "/v1/subscriptions/"+sub.ID+"/dead-letters", nil); r.code != http.StatusOK {
		t.Fatalf("dead letters: %d %s", r.code, r.body)
	}
	// Another chain: not_found.
	other := p
	other.ClientID = "another_client"
	if r := w.send(other, http.MethodGet, "/v1/subscriptions/"+sub.ID+"/events", nil); r.code != http.StatusNotFound {
		t.Fatalf("other chain: %d %s", r.code, r.body)
	}
	if r := w.send(p, http.MethodDelete, "/v1/subscriptions/"+sub.ID, nil); r.code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", r.code, r.body)
	}
	// Scopes: events:read is needed to read.
	if r := w.send(w.principal(core.ScopeOpsRead), http.MethodGet, "/v1/subscriptions", nil); r.code != http.StatusForbidden {
		t.Fatalf("without events:read: %d %s", r.code, r.body)
	}
}

// sseReader reads SSE frames (blank-line separated) from a response body.
type sseReader struct{ sc *bufio.Scanner }

func (r sseReader) frame(t *testing.T) map[string]string {
	t.Helper()
	f := map[string]string{}
	for r.sc.Scan() {
		line := r.sc.Text()
		if line == "" {
			if len(f) > 0 {
				return f
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			f["comment"] = line
			continue
		}
		k, v, _ := strings.Cut(line, ": ")
		f[k] = v
	}
	t.Fatalf("stream ended: %v", r.sc.Err())
	return nil
}

func TestStreamFramesAndReplacement(t *testing.T) {
	w, subs := subsWorld(t)
	p := w.principal(core.ScopeEventsRead)
	r := w.send(p, http.MethodPost, "/v1/subscriptions", map[string]any{})
	var sub struct {
		ID string `json:"id"`
	}
	r.json(&sub)
	srv := httptest.NewServer(w.h)
	defer srv.Close()
	open := func(lastID string) (*http.Response, sseReader) {
		req, err := http.NewRequest(http.MethodGet, srv.URL+"/v1/subscriptions/"+sub.ID+"/stream", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+w.token(p))
		req.Header.Set("Accept", "text/event-stream")
		if lastID != "" {
			req.Header.Set("Last-Event-ID", lastID)
		}
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") ||
			res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("stream: %d %v", res.StatusCode, res.Header)
		}
		return res, sseReader{bufio.NewScanner(res.Body)}
	}
	res1, s1 := open("")
	defer res1.Body.Close()
	if f := s1.frame(t); f["retry"] != "3000" {
		t.Fatalf("first frame %v", f)
	}
	body := `{"id":"evt_aaaaaaaaaaaaaaaaaaaaaaaaaa","type":"issue.updated","time":"2026-12-06T09:00:00Z","item":{"text":"two\nlines"}}`
	if err := subs.Enqueue(context.Background(), nil, w.wsp, core.SubscriptionID(sub.ID),
		[]core.QueuedEvent{{ID: "evt_aaaaaaaaaaaaaaaaaaaaaaaaaa", Type: "issue.updated", Body: json.RawMessage(body)}}); err != nil {
		t.Fatal(err)
	}
	f := s1.frame(t)
	if f["event"] != "event" || !strings.HasPrefix(f["id"], "cur_") || !strings.Contains(f["data"], `two\nlines`) {
		t.Fatalf("event frame %v", f)
	}
	res2, s2 := open(f["id"])
	defer res2.Body.Close()
	_ = s2.frame(t)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if f := s1.frame(t); f["event"] == "replaced" {
			return
		}
	}
	t.Fatal("the first stream wasn't replaced")
}

func TestSubscriptionRoutesWithoutTheStoreAnswerInternal(t *testing.T) {
	w := newWorld(t)
	r := w.send(w.principal(core.ScopeEventsRead), http.MethodGet, "/v1/subscriptions/sub_aaaaaaaaaaaaaaaaaaaaaaaaaa/events", nil)
	if r.code != http.StatusInternalServerError {
		t.Fatalf("%d %s", r.code, r.body)
	}
}
