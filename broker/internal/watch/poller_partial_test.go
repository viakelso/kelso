package watch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"testing"

	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/pollspec"
)

// cannedOut answers every call with resp, its body cut at the call's cap as the outbound cuts it, and counts calls.
type cannedOut struct {
	body   []byte
	secret []byte
	calls  int
}

func (o *cannedOut) Do(_ context.Context, c verify.Call) (*verify.Response, error) {
	o.calls++
	r := &verify.Response{Status: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: bytes.Clone(o.body), Injected: [][]byte{bytes.Clone(o.secret)}}
	if int64(len(r.Body)) > c.MaxResponseBytes {
		r.Body, r.Truncated = r.Body[:c.MaxResponseBytes], true
	}
	return r, nil
}

// partialRun is a pollRun of the sample manifest's fan-out over /channels (each.first: /search), its responses
// capped at maxb bytes; pinned makes the listing route one that pins the account.
func partialRun(t *testing.T, out verify.Outbound, maxb int, pinned bool) *pollRun {
	t.Helper()
	b, err := os.ReadFile("testdata/sample.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	list := map[string]any{"method": "GET", "path": "/channels"}
	if pinned {
		list["account"] = "/0/owner"
	}
	for _, o := range m["ops"].([]any) {
		if op := o.(map[string]any); op["id"] == "sample.message.list" {
			op["routes"] = append(op["routes"].([]any), list, map[string]any{"method": "GET", "path": "/search"})
		}
	}
	m["limits"] = map[string]any{"max_response_bytes": maxb}
	w := m["watches"].(map[string]any)["sample.message.created"].(map[string]any)
	delete(w, "stream")
	w["requests_per_poll"] = 4
	w["each"] = map[string]any{"request": map[string]any{"method": "GET", "path": "/channels"}, "list": "",
		"id": "/id", "arg": "channel", "into": "/channel", "max": 2, "pages": map[string]any{"style": "none", "max": 1},
		"first": map[string]any{"op": "sample.message.list@1", "request": map[string]any{"method": "GET", "path": "/search"},
			"list": "/matches", "id": "/channel", "item": "/ts", "at": "/ts"}}
	if b, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	ms, err := state.NewManifests([]state.ManifestSource{{JSON: b}})
	if err != nil {
		t.Fatal(err)
	}
	sm, ok := ms.Get("sample", 1)
	if !ok {
		t.Fatal("no sample manifest")
	}
	bound, err := sm.Router.Bind(nil)
	if err != nil {
		t.Fatal(err)
	}
	spec := sm.Manifest.Watches["sample.message.created"]
	rec := brokerlocal.ConnectionRecord{ID: "con-1", Slots: []string{brokerlocal.SlotDefault}, Account: "acct-1",
		Ceiling: brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"sample.*"}}}
	return &pollRun{out: out, scan: leakscan.Scanner{}, rec: rec, m: sm, bound: bound, spec: spec,
		g: pollGrant(brokerlocal.SourceRecord{Con: rec.ID, Kind: "sample.message.created"}, spec.Op)}
}

func refusal(err error) string {
	var re *RefusalError
	if errors.As(err, &re) {
		return re.Code
	}
	return ""
}

// A fan-out's listing over the cap is answered in part only where the poll can use a part (Request.Partial) and the
// route doesn't pin the account; the part never ends in the start of a secret, which the scan alone would miss.
func TestPollRunPartialListing(t *testing.T) {
	secret := []byte("tok-0123456789abcdefghij")
	head := `[{"id":"c1"},{"id":"c2","name":"`
	body := []byte(head + string(secret) + `"}]`)
	maxb := len(head) + 10 // the cut falls inside the secret
	list := pollspec.Request{Method: http.MethodGet, Path: "/channels", Partial: true}

	p := partialRun(t, &cannedOut{body: body, secret: secret}, maxb, false)
	resp, err := p.Do(context.Background(), list)
	if err != nil {
		t.Fatalf("partial listing: %v", err)
	}
	if !resp.Truncated || string(resp.Body) != head {
		t.Fatalf("partial listing: truncated %v body %q, want %q", resp.Truncated, resp.Body, head)
	}
	if bytes.Contains(resp.Body, secret[:4]) {
		t.Fatalf("the part keeps the secret's start: %q", resp.Body)
	}

	notPartial := list
	notPartial.Partial = false
	p = partialRun(t, &cannedOut{body: body, secret: secret}, maxb, false)
	if _, err := p.Do(context.Background(), notPartial); refusal(err) != grant.RefusalResponseTooLarge {
		t.Errorf("a request that isn't Partial: %v, want response_too_large", err)
	}

	p = partialRun(t, &cannedOut{body: body, secret: secret}, maxb, true)
	if _, err := p.Do(context.Background(), list); refusal(err) != grant.RefusalResponseTooLarge {
		t.Errorf("a route that pins the account: %v, want response_too_large", err)
	}

	whole := []byte(`[{"id":"c1"}]`)
	p = partialRun(t, &cannedOut{body: whole, secret: secret}, maxb, false)
	if resp, err := p.Do(context.Background(), list); err != nil || resp.Truncated || !bytes.Equal(resp.Body, whole) {
		t.Errorf("a listing within the cap: %v %v %q", err, resp.Truncated, resp.Body)
	}
}

// A poll sends at most one recency request, and none when the scheduler couldn't reserve it.
func TestPollRunOneRecencyRequest(t *testing.T) {
	search := pollspec.Request{Method: http.MethodGet, Path: "/search", Op: "sample.message.list@1", First: true}
	out := &cannedOut{body: []byte(`{"matches":[]}`)}
	p := partialRun(t, out, 1<<20, false)
	if _, err := p.Do(context.Background(), search); err != nil {
		t.Fatalf("first recency request: %v", err)
	}
	if _, err := p.Do(context.Background(), search); refusal(err) != grant.RefusalRateLimited {
		t.Errorf("second recency request: %v, want rate_limited", err)
	}
	p = partialRun(t, out, 1<<20, false)
	p.noFirst = true
	if _, err := p.Do(context.Background(), search); refusal(err) != grant.RefusalRateLimited || !errors.Is(err, pollspec.ErrNotSent) {
		t.Errorf("unreserved recency request: %v, want rate_limited, not sent", err)
	}
	if out.calls != 1 {
		t.Errorf("%d searches sent, want 1", out.calls)
	}
}
