package appclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/sdk/go/dpop"
)

// gateway is a stub of the test gateway's token and subscription endpoints that checks what the app sends.
type gateway struct {
	t      *testing.T
	srv    *httptest.Server
	app    *App
	mu     sync.Mutex
	acked  []string
	resume string
	ackOn  bool
	jtis   map[string]bool
}

func proofClaims(t *testing.T, proof string) dpop.Claims {
	t.Helper()
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Fatalf("proof %q", proof)
	}
	b, err := b64.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c dpop.Claims
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func (g *gateway) handler(w http.ResponseWriter, r *http.Request) {
	t := g.t
	proof := r.Header.Get("DPoP")
	if proof == "" {
		http.Error(w, "no proof", http.StatusBadRequest)
		return
	}
	c := proofClaims(t, proof)
	if c.HTM != r.Method || !strings.HasSuffix(c.HTU, r.URL.Path) {
		t.Errorf("proof htm/htu %s %s for %s %s", c.HTM, c.HTU, r.Method, r.URL.Path)
	}
	if r.URL.Path == "/oauth2/token" {
		if c.Nonce != "n1" {
			w.Header().Set("DPoP-Nonce", "n1")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"use_dpop_nonce"}`)
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		as := r.PostForm.Get("client_assertion")
		if r.PostForm.Get("client_assertion_type") != AssertionType ||
			VerifyAssertion(g.app.JWKS(), as, "app_x", g.srv.URL, time.Now()) != nil {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"invalid_client"}`)
			return
		}
		g.mu.Lock()
		jti := strings.Split(as, ".")[1]
		replay := g.jtis[jti]
		g.jtis[jti] = true
		g.mu.Unlock()
		if replay {
			t.Error("an assertion was reused")
		}
		switch r.PostForm.Get("grant_type") {
		case "authorization_code":
			if r.PostForm.Get("code") != "c1" || r.PostForm.Get("code_verifier") == "" {
				t.Errorf("code request %v", r.PostForm)
			}
		case "refresh_token":
			if r.PostForm.Get("refresh_token") != "rt1" {
				t.Errorf("refresh %v", r.PostForm)
			}
		}
		_, _ = io.WriteString(w, `{"access_token":"at1","token_type":"DPoP","expires_in":600,"refresh_token":"rt1"}`)
		return
	}
	if r.Header.Get("Authorization") != "DPoP at1" || c.ATH != dpop.ATH("at1") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case !strings.HasPrefix(r.URL.Path, "/v1/subscriptions/sub_1/"):
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"code":"not_found","detail":"subscription"}`)
	case strings.HasSuffix(r.URL.Path, "/events"):
		if r.URL.Query().Get("wait") != "30" || r.URL.Query().Get("limit") != "10" {
			t.Errorf("poll query %v", r.URL.Query())
		}
		_, _ = io.WriteString(w, `{"events":[{"id":"evt_1","type":"issue.opened","time":"2026-01-15T09:30:00Z","subject":{}}],"cursor":"cur_1","more":false}`)
	case strings.HasSuffix(r.URL.Path, "/ack"):
		var in struct{ Cursor string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		g.mu.Lock()
		g.acked = append(g.acked, in.Cursor)
		g.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case strings.HasSuffix(r.URL.Path, "/stream"):
		g.mu.Lock()
		g.resume, g.ackOn = r.Header.Get("Last-Event-ID"), r.URL.Query().Get("ack") == "on_resume"
		g.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, ": heartbeat\n\nid: cur_2\ndata: {\"id\":\"evt_2\"}\n\nid: cur_3\ndata: line1\ndata: line2\n\nevent: replaced\ndata: {}\n\n")
	}
}

func TestAppClient(t *testing.T) {
	g := &gateway{t: t, jtis: map[string]bool{}}
	g.srv = httptest.NewTLSServer(http.HandlerFunc(g.handler))
	defer g.srv.Close()
	app, err := New(g.srv.URL, "https://app.example/cb", g.srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	g.app = app
	app.ClientID = "app_x"

	f := app.Authorize("events:watch")
	p := f.Params()
	if p.Get("client_id") != "app_x" || p.Get("code_challenge_method") != "S256" || p.Get("dpop_jkt") != app.DPoPKey().Thumbprint() ||
		p.Get("resource") != g.srv.URL+"/v1" {
		t.Fatalf("authorize %v", p)
	}
	// A callback with another state or issuer is refused before any request.
	if err := app.Exchange(t.Context(), f, url.Values{"code": {"c1"}, "state": {"x"}, "iss": {g.srv.URL}}); err == nil {
		t.Fatal("a mismatched state was accepted")
	}
	if err := app.Exchange(t.Context(), f, url.Values{"code": {"c1"}, "state": {p.Get("state")}, "iss": {"https://evil"}}); err == nil {
		t.Fatal("a mismatched iss was accepted")
	}
	if err := app.Exchange(t.Context(), f, url.Values{"code": {"c1"}, "state": {p.Get("state")}, "iss": {g.srv.URL}}); err != nil {
		t.Fatal(err)
	}
	if err := app.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}

	page, err := app.Poll(t.Context(), "sub_1", "", 10, 30)
	if err != nil || len(page.Events) != 1 || page.Events[0].Id != "evt_1" || page.Cursor == nil {
		t.Fatalf("poll %+v %v", page, err)
	}
	if err := app.Ack(t.Context(), "sub_1", *page.Cursor); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Poll(t.Context(), "sub_other", "", 0, 0); !isProblem(err, "not_found") {
		t.Fatalf("other subscription: %v", err)
	}

	s, err := app.Stream(t.Context(), "sub_1", "cur_1", true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	var got []SSE
	for {
		ev, err := s.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, ev)
	}
	want := []SSE{{ID: "cur_2", Data: `{"id":"evt_2"}`}, {ID: "cur_3", Data: "line1\nline2"}, {Event: "replaced", Data: "{}"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("stream %v", got)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.acked) != 1 || g.acked[0] != "cur_1" || g.resume != "cur_1" || !g.ackOn {
		t.Fatalf("acked %v resume %q on %v", g.acked, g.resume, g.ackOn)
	}
}

func TestVerifyAssertionRefuses(t *testing.T) {
	app, _ := New("https://gw.test", "https://app.example/cb", nil)
	app.ClientID = "app_x"
	other, _ := New("https://gw.test", "", nil)
	other.ClientID = "app_x"
	as, _ := app.Assertion()
	tampered := []byte(as) // one character differs for certain; a fixed ending could be the one it already has
	if i := len(tampered) - 5; tampered[i] != 'A' {
		tampered[i] = 'A'
	} else {
		tampered[i] = 'B'
	}
	now := time.Now()
	for name, tc := range map[string]struct {
		jwks         json.RawMessage
		as, cid, aud string
		at           time.Time
	}{
		"other key":   {other.JWKS(), as, "app_x", "https://gw.test", now},
		"other cid":   {app.JWKS(), as, "app_y", "https://gw.test", now},
		"other aud":   {app.JWKS(), as, "app_x", "https://other", now},
		"expired":     {app.JWKS(), as, "app_x", "https://gw.test", now.Add(2 * time.Minute)},
		"tampered":    {app.JWKS(), string(tampered), "app_x", "https://gw.test", now},
		"not a JWS":   {app.JWKS(), "x.y", "app_x", "https://gw.test", now},
		"garbage b64": {app.JWKS(), "!!.!!.!!", "app_x", "https://gw.test", now},
	} {
		if VerifyAssertion(tc.jwks, tc.as, tc.cid, tc.aud, tc.at) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := VerifyAssertion(app.JWKS(), as, "app_x", "https://gw.test", now); err != nil {
		t.Fatal(err)
	}
}

// FuzzSSE: the parser never panics and never returns more than MaxSSEEvent of data.
func FuzzSSE(f *testing.F) {
	f.Add("id: 1\ndata: x\n\n")
	f.Add(": c\n\nevent: replaced\n\n")
	f.Add("data")
	f.Fuzz(func(t *testing.T, in string) {
		s := &Stream{body: io.NopCloser(strings.NewReader(in))}
		s.r = bufioReader(s.body)
		for range 1000 {
			ev, err := s.Next()
			if err != nil {
				return
			}
			if len(ev.Data) > MaxSSEEvent {
				t.Fatal("oversize event")
			}
		}
	})
}

func isProblem(err error, code string) bool {
	var p *ProblemError
	return errors.As(err, &p) && p.Code == code
}
