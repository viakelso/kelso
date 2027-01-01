package httpapi_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/upstream"
)

// fakeConfirmations records what the routes ask of the Confirmer.
type fakeConfirmations struct{ created int }

func (f *fakeConfirmations) Create(_ context.Context, _ core.Principal, purpose core.ConfirmPurpose, ref string, _ []byte, _ time.Time) (core.ConfirmChallenge, error) {
	f.created++
	id := core.ConfirmChallengeID(ids.New(ids.PrefixConfirmChallenge))
	return core.ConfirmChallenge{ID: id, Purpose: purpose, Reference: ref, Method: core.ConfirmUpstream,
		Begin: &core.UpstreamBegin{Purpose: core.UpstreamConfirm, Challenge: id}, ExpiresAt: time.Now().Add(time.Minute)}, nil
}

func (f *fakeConfirmations) CreateStepUp(ctx context.Context, p core.Principal, _ core.StepUpRequest, h [32]byte) (core.ConfirmChallenge, error) {
	return f.Create(ctx, p, core.ConfirmStepUp, "", h[:], time.Time{})
}

func (f *fakeConfirmations) Status(_ context.Context, _ core.Principal, id string) (core.ConfirmChallenge, string, string, error) {
	return core.ConfirmChallenge{ID: core.ConfirmChallengeID(id), Method: core.ConfirmUpstream, ExpiresAt: time.Now()},
		core.ConfirmStatusConfirmed, "Adopt", nil
}

func (f *fakeConfirmations) ConfirmPasskey(context.Context, core.Principal, string, json.RawMessage, core.ClientInfo) (string, error) {
	return core.ConfirmStatusConfirmed, nil
}

func (f *fakeConfirmations) Refused(_ context.Context, _ upstream.Result, err error) error {
	return err
}

func (f *fakeConfirmations) LinkBound(context.Context, core.Principal, string) ([]byte, error) {
	return make([]byte, 32), nil
}

// A cross-site POST to begin or /v1/confirm without Kelso-Request or with a foreign Origin: refused.
func TestConfirmRoutesNeedASameOriginPost(t *testing.T) {
	f := &fakeConfirmations{}
	w := newWorld(t, func(c *httpapi.Config) { c.Confirmations = f })
	req := core.StepUpRequest{Workspace: string(w.wsp), Method: "POST", Route: "/v1/admin/connections/{connection}/adopt",
		Params: map[string]string{"connection": "con_" + strings.Repeat("a", 26)}}
	h, err := authn.StepUpRequestHash(req)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"purpose": "step_up", "reference": base64.RawURLEncoding.EncodeToString(h[:]),
		"request": map[string]any{"workspace": req.Workspace, "method": req.Method, "route": req.Route, "params": req.Params,
			"expected_version": nil}}
	for name, c := range map[string]struct {
		hdr  []string
		want string
	}{
		"no Kelso-Request":  {[]string{"Origin", "https://gw.test"}, "Kelso-Request"},
		"foreign Origin":    {[]string{"Kelso-Request", "1", "Origin", "https://evil.example"}, "origin"},
		"Kelso-Request: 2":  {[]string{"Kelso-Request", "2"}, "Kelso-Request"},
		"begin, no header":  {nil, "Kelso-Request"},
		"begin, foreign Or": {[]string{"Kelso-Request", "1", "Origin", "https://evil.example"}, "origin"},
	} {
		path, b := "/v1/confirm", any(body)
		if strings.HasPrefix(name, "begin") {
			path, b = "/v1/auth/upstream/begin", map[string]any{"purpose": "confirm", "challenge_id": "cfm_x"}
		}
		r := w.do(http.MethodPost, path, b, append([]string{client, "web-admin"}, c.hdr...)...)
		if d, _ := r.problem()["detail"].(string); r.code != http.StatusUnauthorized || !strings.Contains(d, c.want) {
			t.Fatalf("%s: %d %s", name, r.code, r.body)
		}
	}
	// The callback is a GET only: a cross-site form POST (response_mode=form_post) is not navigational, so it meets
	// the CSRF check, and no handler serves it in any case.
	if r := w.do(http.MethodPost, "/auth/upstream/callback", "state=s&code=c", client, "web-admin", "Origin",
		"https://evil.example", "Content-Type", "application/x-www-form-urlencoded"); r.code < 400 || r.code >= 500 {
		t.Fatalf("POST callback: %d %s", r.code, r.body)
	}
	if f.created != 0 {
		t.Fatalf("%d challenges created by cross-site requests", f.created)
	}
	r := w.do(http.MethodPost, "/v1/confirm", body, client, "web-admin", "Kelso-Request", "1", "Origin", "https://gw.test")
	if r.code != http.StatusOK || f.created != 1 {
		t.Fatalf("same-origin create: %d %s", r.code, r.body)
	}
	var ch struct {
		ChallengeID string `json:"challenge_id"`
		Method      string `json:"method"`
		Begin       struct {
			Purpose     string `json:"purpose"`
			ChallengeID string `json:"challenge_id"`
		} `json:"begin"`
	}
	r.json(&ch)
	if ch.Method != "upstream" || ch.Begin.Purpose != "confirm" || ch.Begin.ChallengeID != ch.ChallengeID {
		t.Fatalf("challenge %s", r.body)
	}
	// The reference must be the request's hash.
	bad := map[string]any{"purpose": "step_up", "reference": "x", "request": body["request"]}
	if r := w.do(http.MethodPost, "/v1/confirm", bad, client, "web-admin", "Kelso-Request", "1"); r.code != http.StatusBadRequest {
		t.Fatalf("wrong reference: %d %s", r.code, r.body)
	}
	// The CLI's token carries no ambient credential: no header needed. Its poll is a GET.
	p := w.principal()
	if r := w.send(p, http.MethodPost, "/v1/confirm", body); r.code != http.StatusOK {
		t.Fatalf("CLI create: %d %s", r.code, r.body)
	}
	if r := w.send(p, http.MethodGet, "/v1/confirm/"+ch.ChallengeID, nil); r.code != http.StatusOK {
		t.Fatalf("poll: %d %s", r.code, r.body)
	}
}
