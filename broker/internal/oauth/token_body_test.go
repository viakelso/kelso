package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// TestTokenBody: token_body json sends the same parameters as one JSON object, the client secret where client_auth
// says, and the manifest's fixed headers. Without it the request stays a form. Either way a token URL outside the
// connection's fence gets nothing.
func TestTokenBody(t *testing.T) {
	type got struct {
		header http.Header
		body   []byte
	}
	var reqs []got
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		reqs = append(reqs, got{r.Header, b})
		_, _ = io.WriteString(w, `{"access_token":"at"}`)
	}))
	defer srv.Close()
	m := &Manager{c: Config{HTTP: srv.Client(), UserAgent: "kelso-broker/test", Now: time.Now}}
	tg, err := netguard.ParseURL(srv.URL + "/token")
	if err != nil {
		t.Fatal(err)
	}
	rec := brokerlocal.ConnectionRecord{Fence: map[string][]brokerlocal.FenceEntry{brokerlocal.SlotOAuth: {brokerlocal.FenceEntryOf(tg)}}}
	fixed := &manifest.Headers{Fixed: map[string]string{"Api-Version": "2022-06-28", "Authorization": "no"}}
	form := func() url.Values {
		return url.Values{"grant_type": {"authorization_code"}, "code": {`a"b&c`}}
	}
	send := func(o manifest.OAuth) error {
		o.TokenURL = srv.URL + o.TokenURL
		_, err := m.tokenRequest(context.Background(), rec, &o, fixed, app{id: "id", secret: []byte("sec")}, form())
		return err
	}
	for _, tc := range []struct {
		auth   string
		secret string // the client_secret in the body
	}{{"basic", ""}, {"post", "sec"}} {
		reqs = nil
		if err := send(manifest.OAuth{TokenURL: "/token", ClientAuth: tc.auth, TokenBody: manifest.TokenBodyJSON}); err != nil {
			t.Fatal(err)
		}
		var body map[string]string
		if err := json.Unmarshal(reqs[0].body, &body); err != nil {
			t.Fatalf("%s: not a JSON object of strings: %v", tc.auth, err)
		}
		h := reqs[0].header
		if h.Get("Content-Type") != "application/json" || body["code"] != `a"b&c` || body["client_secret"] != tc.secret {
			t.Errorf("%s: content type %q, body keys %d", tc.auth, h.Get("Content-Type"), len(body))
		}
		if h.Get("Api-Version") != "2022-06-28" || h.Get("Authorization") == "no" {
			t.Errorf("%s: fixed headers: version %q", tc.auth, h.Get("Api-Version"))
		}
	}
	reqs = nil
	if err := send(manifest.OAuth{TokenURL: "/token", ClientAuth: "post"}); err != nil {
		t.Fatal(err)
	}
	if f, err := url.ParseQuery(string(reqs[0].body)); err != nil || f.Get("code") != `a"b&c` ||
		reqs[0].header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Error("the default is no longer a form")
	}
	reqs = nil
	if err := send(manifest.OAuth{TokenURL: "/other", ClientAuth: "basic", TokenBody: manifest.TokenBodyJSON}); !errors.Is(err, ErrFence) || len(reqs) != 0 {
		t.Fatalf("outside the fence: %v, %d requests", err, len(reqs))
	}
}
