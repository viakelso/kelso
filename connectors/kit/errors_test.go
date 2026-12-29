package kit_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/kit"
)

// Service answers map to 09's error classes, with the retry delay.
func TestErrorFor(t *testing.T) {
	tests := []struct {
		status int
		header http.Header
		body   string
		class  kit.ErrorClass
		msg    string
		retry  int
	}{
		{400, nil, `{"message":"Problems parsing JSON"}`, kit.ErrInvalidInput, "Problems parsing JSON", 0},
		{422, nil, `{"message":"Validation Failed","errors":[{"message":"title is missing"},"x"]}`, kit.ErrInvalidInput, "Validation Failed; title is missing; x", 0},
		{401, nil, `{"message":"Bad credentials for token ghp_` + "abc" + `"}`, kit.ErrAuthInvalid, "Unauthorized", 0},
		{403, nil, `{"message":"Resource not accessible by integration"}`, kit.ErrSourceForbidden, "Resource not accessible by integration", 0},
		{403, http.Header{"X-Ratelimit-Remaining": {"0"}, "X-Ratelimit-Reset": {"1768469460"}}, `{"message":"API rate limit exceeded"}`, kit.ErrRateLimited, "API rate limit exceeded", 60},
		{403, http.Header{"Retry-After": {"30"}}, ``, kit.ErrRateLimited, "Forbidden", 30},
		{404, nil, `{"error":{"code":404,"message":"Requested entity was not found."}}`, kit.ErrNotFound, "Requested entity was not found.", 0},
		{410, nil, ``, kit.ErrNotFound, "Gone", 0},
		{409, nil, `{"errorMessages":["Issue is locked"]}`, kit.ErrConflict, "Issue is locked", 0},
		{412, nil, ``, kit.ErrConflict, "Precondition Failed", 0},
		{429, nil, ``, kit.ErrRateLimited, "Too Many Requests", kit.DefaultRetryAfter},
		{429, http.Header{"Retry-After": {"0"}}, ``, kit.ErrRateLimited, "Too Many Requests", 1},
		{429, http.Header{"Retry-After": {"Thu, 15 Jan 2026 09:30:42 GMT"}}, ``, kit.ErrRateLimited, "Too Many Requests", 42},
		{429, http.Header{"Retry-After": {"soon"}}, ``, kit.ErrRateLimited, "Too Many Requests", kit.DefaultRetryAfter},
		{429, http.Header{"Retry-After": {"999999999"}}, ``, kit.ErrRateLimited, "Too Many Requests", 86400},
		{500, nil, `<html>boom</html>`, kit.ErrTransient, "Internal Server Error", 0},
		{503, http.Header{"Retry-After": {"5"}}, `{"error":"service_unavailable"}`, kit.ErrTransient, "service_unavailable", 5},
		{408, nil, ``, kit.ErrTransient, "Request Timeout", 0},
		{418, http.Header{"Content-Type": {"text/plain; charset=utf-8"}}, "I'm\na\tteapot", kit.ErrInvalidInput, "I'm a teapot", 0},
		{302, nil, ``, kit.ErrTransient, "Found", 0},
		{599, nil, ``, kit.ErrTransient, "status 599", 0},
		{400, nil, `{"error":"invalid_auth","error_description":"token xoxb-KELSOCANARY-123456789 is revoked"}`, kit.ErrInvalidInput, "token [redacted] is revoked; invalid_auth", 0},
	}
	for _, tt := range tests {
		e := kit.ErrorFor(&kit.Response{Status: tt.status, Header: tt.header, Body: []byte(tt.body)}, now)
		if e.Class != tt.class || e.Message != tt.msg || e.RetryAfter != tt.retry || e.Status != tt.status {
			t.Errorf("%d %s: got %+v, want class %s message %q retry %d", tt.status, tt.body, *e, tt.class, tt.msg, tt.retry)
		}
	}
	if e := kit.ErrorFor(nil, now); e.Class != kit.ErrTransient {
		t.Errorf("nil response: %+v", e)
	}
}

func TestScrub(t *testing.T) {
	tests := map[string]string{
		"plain words stay":                          "plain words stay",
		"Authorization: Bearer abcdef123456":        "Authorization: Bearer [redacted]",
		"password=hunter2hunter2&x=1":               "password=[redacted]&x=1",
		"key AKIAABCDEFGHIJKLMNOP here":             "key [redacted] here",
		"jwt eyJhbGciOi.eyJzdWIiOiIx.sig":           "jwt [redacted]",
		"hash 0123456789abcdef0123456789abcdef0123": "hash [redacted]",
		"line\nbreak\u202eRTL\u0000nul":             "line break RTL nul",
	}
	for in, want := range tests {
		if got := kit.Scrub(in, 300); got != want {
			t.Errorf("Scrub(%q) = %q, want %q", in, got, want)
		}
	}
	if got := kit.Scrub(strings.Repeat("ab ", 200), 10); got != "ab ab ab …" {
		t.Errorf("cap: %q", got)
	}
	if got := kit.Scrub("bad \xff utf8", 50); got != "bad utf8" {
		t.Errorf("utf8: %q", got)
	}
}

// Property: no canary survives Scrub, whatever text surrounds it.
func TestScrubRemovesCanaries(t *testing.T) {
	kinds := []func(string) string{canary.New, canary.GitHubPAT, canary.GitHubOAuth, canary.SlackBot, canary.SlackUser,
		canary.GoogleAccess, canary.Refresh, canary.ClientSecret}
	rapid.Check(t, func(rt *rapid.T) {
		secret := rapid.SampledFrom(kinds).Draw(rt, "kind")(rapid.StringMatching(`[a-z0-9-]{1,12}`).Draw(rt, "name"))
		sep := rapid.SampledFrom([]string{" ", "", "\"", "=", ":", "\n", "'", "(", "token ", "Bearer "}).Draw(rt, "sep")
		pre := rapid.String().Draw(rt, "pre")
		post := rapid.String().Draw(rt, "post")
		got := kit.Scrub(pre+sep+secret+sep+post, kit.MaxErrorMessage)
		if strings.Contains(got, canary.Marker) {
			rt.Fatalf("canary survived: %q", got)
		}
	})
}

func TestDecodeResponse(t *testing.T) {
	var out struct{ A int }
	if err := kit.DecodeResponse(jsonResp(200, `{"A":1,"B":2}`), &out, now); err != nil || out.A != 1 {
		t.Fatalf("%v %+v", err, out)
	}
	if err := kit.DecodeResponse(&kit.Response{Status: 204}, &out, now); err != nil {
		t.Fatal(err)
	}
	if err := kit.DecodeResponse(jsonResp(200, `not json`), &out, now); !errors.Is(err, kit.ErrUpstreamBody) {
		t.Fatal(err)
	}
	if err := kit.DecodeResponse(jsonResp(200, `not json`), nil, now); err != nil {
		t.Fatal(err)
	}
	var se *kit.Error
	if err := kit.DecodeResponse(jsonResp(404, `{}`), &out, now); !errors.As(err, &se) || se.Class != kit.ErrNotFound {
		t.Fatal(err)
	}
}

func TestLinkNext(t *testing.T) {
	tests := []struct {
		link string
		page string
		ok   bool
	}{
		{`<https://api.github.com/repos/a/b/issues?page=2&per_page=30>; rel="next", <https://api.github.com/repos/a/b/issues?page=5>; rel="last"`, "2", true},
		{`<https://x/?page=1>; rel="prev", <https://x/?page=3>; rel=next`, "3", true},
		{`<https://x/?a=1,2&page=4>; title="a, b; c"; rel="first next"`, "4", true},
		{`<https://x/?page=9>; rel="last"`, "", false},
		{`garbage`, "", false},
		{`<https://x/?page=%zz>; rel="next"`, "", false},
		{``, "", false},
	}
	for _, tt := range tests {
		h := http.Header{}
		if tt.link != "" {
			h.Set("Link", tt.link)
		}
		q, ok := kit.LinkNext(h)
		if ok != tt.ok || q.Get("page") != tt.page {
			t.Errorf("LinkNext(%q) = %v %v", tt.link, q, ok)
		}
	}
}

func TestLineDiff(t *testing.T) {
	tests := []struct{ a, b, want string }{
		{"mine", "edited", "- mine\n+ edited"},
		{"a\nb\nc", "a\nx\nc", "  a\n- b\n+ x\n  c"},
		{"", "new", "+ new"},
		{"old", "", "- old"},
		{"same", "same", "  same"},
	}
	for _, tt := range tests {
		if got := kit.LineDiff(tt.a, tt.b); got != tt.want {
			t.Errorf("LineDiff(%q, %q) = %q, want %q", tt.a, tt.b, got, tt.want)
		}
	}
	long := strings.Repeat("x\n", 1000)
	if got := kit.LineDiff(long, ""); !strings.HasSuffix(got, "\n…") || strings.Count(got, "\n") > 401 {
		t.Errorf("long diff not cut")
	}
	if p := kit.Change("a", "b"); p.Before != "a" || p.After != "b" || p.Text != "- a\n+ b" {
		t.Errorf("Change = %+v", p)
	}
}

func FuzzScrub(f *testing.F) {
	f.Add("Bearer abc", 10)
	f.Add("\u202e\x00"+canary.New("x"), 300)
	f.Fuzz(func(t *testing.T, s string, n int) {
		n = n%400 + 1
		if n < 1 {
			n = 1
		}
		got := kit.Scrub(s, n)
		if len([]rune(got)) > n {
			t.Fatalf("Scrub cap %d: %d runes", n, len([]rune(got)))
		}
		if strings.ContainsAny(got, "\x00\n\r\t\u202e") {
			t.Fatalf("control character survived: %q", got)
		}
	})
}

func FuzzLinkNext(f *testing.F) {
	f.Add(`<https://x/?page=2>; rel="next"`)
	f.Add(`<a>, <b>; rel=next; x="\"", <`)
	f.Fuzz(func(t *testing.T, s string) {
		h := http.Header{}
		h.Set("Link", s)
		_, _ = kit.LinkNext(h)
	})
}

// fuzzCanaries are the secrets FuzzErrorFor plants; the seed corpus carries each in the shapes services use.
var fuzzCanaries = []string{canary.New("x"), canary.GitHubPAT("x"), canary.SlackBot("x"), canary.GoogleAccess("x"), canary.Refresh("x")}

func FuzzErrorFor(f *testing.F) {
	f.Add(400, []byte(`{"message":"x","errors":[{"message":"y"}]}`), "")
	f.Add(429, []byte(``), "Mon, 02 Jan 2006 15:04:05 GMT")
	for i, c := range fuzzCanaries {
		f.Add(400+i, []byte(`{"message":"bad token `+c+`","error":"`+c+`"}`), "")
		f.Add(500, []byte("token="+c+"; Bearer "+c), "1")
		f.Add(403, []byte(`{"errors":["`+c+`",{"message":"(`+c+`)"}]}`), "")
	}
	f.Fuzz(func(t *testing.T, status int, body []byte, retry string) {
		h := http.Header{"Retry-After": {retry}, "Content-Type": {"text/plain"}}
		e := kit.ErrorFor(&kit.Response{Status: status, Header: h, Body: body}, now)
		if e.Class == "" || len([]rune(e.Message)) > kit.MaxErrorMessage || e.RetryAfter < 0 || e.RetryAfter > 86400 {
			t.Fatalf("%+v", e)
		}
		for _, c := range fuzzCanaries {
			if bytes.Contains(body, []byte(c)) && strings.Contains(e.Message, c) {
				t.Fatalf("canary in message: %q", e.Message)
			}
		}
	})
}

func FuzzInvokeInput(f *testing.F) {
	f.Add([]byte(`{"owner":"a","number":1,"body":"x"}`))
	f.Add([]byte(`{"owner":"a","number":1,"body":"x","labels":["a"],"meta":{"note":"n","secret":"s"}}`))
	f.Add([]byte(`{"owner":"a","owner":"b"}`))
	f.Add([]byte(`[[[[`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		ctx := newCtx(mCommentCreate, func(*kit.Prepared) *kit.Response { return jsonResp(201, `{"id":1,"body":"x"}`) })
		d, err := commentCreate.Describe(ctx, raw)
		if err != nil {
			var ce *kit.CallError
			if !errors.As(err, &ce) {
				t.Fatalf("not a CallError: %v", err)
			}
			return
		}
		// Accepted input is a JSON object the typed decoder agrees with, and runs.
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			t.Fatalf("accepted non-object %q", raw)
		}
		if _, err := commentCreate.Invoke(ctx, raw); err != nil {
			var pe *kit.CallError
			if !errors.As(err, &pe) || pe.Code != "invalid_input" {
				t.Fatalf("accepted input failed to run: %v", err)
			}
		}
		if len([]rune(d.Summary)) > 500 {
			t.Fatal("summary too long")
		}
	})
}

func FuzzOpenCursor(f *testing.F) {
	f.Add("kc1.AAAA")
	f.Add("kc1.")
	f.Add("")
	sealer := newSealer(f)
	f.Fuzz(func(t *testing.T, cursor string) {
		in, _ := json.Marshal(map[string]any{"owner": "a", "cursor": cursor})
		ctx := sealingCtx{newCtx(mThingList, pagedThings(3)), sealer}
		_, err := thingList.Invoke(ctx, in)
		if cursor == "" {
			if err != nil {
				t.Fatal(err)
			}
			return
		}
		var ce *kit.CallError
		if !errors.As(err, &ce) || (ce.Code != "cursor_invalid" && ce.Code != "invalid_input") {
			t.Fatalf("forged cursor %q: %v", cursor, err)
		}
	})
}
