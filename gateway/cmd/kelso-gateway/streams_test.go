package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// An open event stream ends when the access it was opened with does, and gives nothing after that.
func TestEventStreamEndsWithItsAccess(t *testing.T) {
	home, _, _ := newSides(t)
	bg, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = home.events.Run(bg) }()
	t.Cleanup(func() { stop(); <-done })
	srv := httptest.NewServer(home.handler)
	t.Cleanup(srv.Close)

	pk := newProofKey(t)
	setStatus := func(s string) {
		if err := home.st.WithWorkspace(t.Context(), home.cfg.Workspace, func(q *store.Queries) error {
			_, err := q.TeamSetUserStatus(t.Context(), s, time.Now(), string(home.cfg.Workspace), string(home.ownerID))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		cookie bool
		late   bool // an event is queued right after; without one only the signal ends the stream before the next check
		end    func(p core.Principal)
		code   string
	}{
		"token revoked": {code: "unauthenticated", end: func(p core.Principal) {
			if err := home.tokens.RevokeFamily(t.Context(), p.Workspace, p.Family, "test"); err != nil {
				t.Fatal(err)
			}
		}},
		"signed out": {cookie: true, code: "unauthenticated", end: func(p core.Principal) {
			if err := home.authn.SignOut(t.Context(), p, false); err != nil {
				t.Fatal(err)
			}
		}},
		"user disabled": {code: "user_disabled", end: func(core.Principal) { setStatus("disabled") }},
		"token revoked, then an event": {late: true, code: "unauthenticated", end: func(p core.Principal) {
			if err := home.tokens.RevokeFamily(t.Context(), p.Workspace, p.Family, "test"); err != nil {
				t.Fatal(err)
			}
		}},
		"signed out, then an event": {cookie: true, late: true, code: "unauthenticated", end: func(p core.Principal) {
			if err := home.authn.SignOut(t.Context(), p, false); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			defer setStatus("active")
			var auth func(*http.Request)
			var p core.Principal
			if c.cookie {
				ck := home.cookie()
				auth = func(r *http.Request) { browser(r); r.Header.Set("Cookie", ck) }
				r := httptest.NewRequest(http.MethodGet, gwOrigin+"/v1/me", nil)
				auth(r)
				var err error
				if p, err = home.authn.Authenticate(t.Context(), r); err != nil {
					t.Fatal(err)
				}
			} else {
				tr, err := deviceLogin(t, home, pk)
				if err != nil {
					t.Fatal(err)
				}
				proof := func(method, path string) string {
					nonce, err := home.tokens.DPoPNonce(t.Context(), home.cfg.Workspace)
					if err != nil {
						t.Fatal(err)
					}
					return pk.proof(t, method, gwOrigin+path, nonce, tr.AccessToken)
				}
				auth = func(r *http.Request) {
					r.Header.Set("Authorization", "DPoP "+tr.AccessToken)
					r.Header.Set("DPoP", proof(r.Method, r.URL.Path))
				}
				if p, err = home.tokens.VerifyAccess(t.Context(), core.AccessRequest{Token: tr.AccessToken, Scheme: "DPoP",
					DPoP: proof(http.MethodGet, "/v1/me"), Method: http.MethodGet, URL: gwOrigin + "/v1/me", Resource: "/v1"}); err != nil {
					t.Fatal(err)
				}
			}
			r := httptest.NewRequest(http.MethodPost, gwOrigin+"/v1/subscriptions", strings.NewReader(`{"system_types":["watch.paused"]}`))
			r.Header.Set("Content-Type", "application/json")
			auth(r)
			a := home.serve(r)
			var sub struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(a.body, &sub); err != nil || a.code != http.StatusCreated {
				t.Fatalf("subscription: %d %s", a.code, a.body)
			}
			event := func() string {
				t.Helper()
				id := ids.New(ids.PrefixWatch)
				if err := home.events.System(t.Context(), p.Workspace, core.Audience{Root: p.Root()}, "watch.paused", id, nil); err != nil {
					t.Fatal(err)
				}
				return id
			}
			// Shorter than the interval between two checks: a quiet stream ends in time by the signal only.
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/subscriptions/"+sub.ID+"/stream", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = strings.TrimPrefix(gwOrigin, "https://")
			auth(req)
			res, err := srv.Client().Do(req) // #nosec G704 -- the test's own server
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = res.Body.Close() }()
			if res.StatusCode != http.StatusOK {
				b, _ := io.ReadAll(res.Body)
				t.Fatalf("stream: %d %s", res.StatusCode, b)
			}
			lines := bufio.NewReader(res.Body)
			// until reads up to a line with want; it reports whether one came before the stream ended.
			until := func(want string) (seen string, ok bool) {
				t.Helper()
				for {
					l, err := lines.ReadString('\n')
					seen += l
					switch {
					case strings.Contains(l, want):
						return seen, true
					case errors.Is(err, io.EOF):
						return seen, false
					case err != nil:
						t.Fatalf("the stream didn't end: %v\n%s", err, seen)
					}
				}
			}
			for range 2 {
				if got, ok := until(event()); !ok {
					t.Fatalf("the stream ended before its access: %s", got)
				}
			}
			c.end(p)
			late := "an event"
			if c.late {
				late = event()
			}
			got, ok := until(late)
			if ok {
				t.Fatalf("an event after the access ended: %s", got)
			}
			if !strings.Contains(got, "event: error\n") || !strings.Contains(got, `"code":"`+c.code+`"`) {
				t.Fatalf("the stream ended with %q", got)
			}
		})
	}
}

// deviceLogin signs a device of the side's owner in and returns its tokens.
func deviceLogin(t *testing.T, s *side, pk proofKey) (core.TokenResult, error) {
	t.Helper()
	ctx, wsp := t.Context(), s.cfg.Workspace
	proof := func(path string) string {
		nonce, err := s.tokens.DPoPNonce(ctx, wsp)
		if err != nil {
			t.Fatal(err)
		}
		return pk.proof(t, http.MethodPost, gwOrigin+path, nonce)
	}
	g, err := s.tokens.DeviceAuthorization(ctx, wsp, core.DeviceAuthorizationRequest{ClientID: "kelso-cli", Scope: cliScopes,
		DPoP: proof("/oauth2/device_authorization"), Method: http.MethodPost, URL: gwOrigin + "/oauth2/device_authorization",
		ClientAddr: "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	uid, code := string(s.ownerID), tokens.NormalizeUserCode(g.UserCode)
	if err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error { // what a confirmed approval stores
		_, err := q.DecideDeviceAuthorization(ctx, store.DecideDeviceAuthorizationParams{Status: "approved", UserID: &uid,
			DeviceName: "laptop", WorkspaceID: string(wsp), UserCode: code, Now: time.Now()})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return s.tokens.Token(ctx, wsp, core.TokenRequest{GrantType: tokens.GrantDeviceCode, ClientID: "kelso-cli",
		DeviceCode: g.DeviceCode, DPoP: proof("/oauth2/token"), Method: http.MethodPost, URL: gwOrigin + "/oauth2/token"})
}
