package kelso

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"viakelso.com/kelso/sdk/go/api"
	"viakelso.com/kelso/sdk/go/jcs"
)

// StepUpRequest is the request a step-up assertion is bound to (05 Step-up): the method, the route template as the
// OpenAPI document writes it, the path and query parameters, the full JSON body as sent (nothing is stripped: a
// credential put includes its sealed ciphertext, which binds the exact credential; a writeOnly value is bound by its
// digest, StepUpBound), and the ETag the change expects
// (If-Match), if any, in the workspace the request is for (GET /v1/me names it). api/testvectors/stepup.json
// pins the construction.
type StepUpRequest struct {
	Workspace       string // the workspace id, "wsp_…"
	Method          string
	Route           string            // e.g. "/v1/admin/connections/{connection}/adopt"
	Params          map[string]string // path and query parameters by name
	Body            any               // the decoded JSON body as sent; nil for no body
	ExpectedVersion string            // If-Match value, "" for none
}

// StepUpRequestHash returns base64url(SHA-256(JCS({workspace, method, route, params, body, expected_version}))),
// the request_hash of POST /v1/auth/step-up/options, for r as sent: the body's write-only values are bound by their
// digest first (StepUpBound).
func StepUpRequestHash(r StepUpRequest) (string, error) {
	b, err := StepUpBound(r)
	if err != nil {
		return "", err
	}
	return StepUpBoundHash(b)
}

// StepUpBound returns r in the form a step-up binds and the gateway stores and shows (GET /v1/auth/step-up/{id}/hand-off):
// the value at each of the route's write-only paths (writeOnlyPaths: a property its request schema marks writeOnly, by
// position, such as a provider's client_secret) is "sha256:" + base64url(SHA-256(JCS(value))) instead. A key of the
// same name elsewhere, in a free-form object such as a policy's rules, is kept. The digest is only as strong as the value is
// unguessable; a provider's client secret is high-entropy.
func StepUpBound(r StepUpRequest) (StepUpRequest, error) {
	if r.Body == nil {
		return r, nil
	}
	raw, err := json.Marshal(r.Body)
	if err != nil {
		return StepUpRequest{}, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var body any
	if err := d.Decode(&body); err != nil {
		return StepUpRequest{}, err
	}
	for _, p := range writeOnlyPaths[r.Method+" "+r.Route] {
		if err := digestAt(body, p); err != nil {
			return StepUpRequest{}, err
		}
	}
	r.Body = body
	return r, nil
}

// StepUpBoundHash returns the request hash of a request already in its bound form (StepUpBound), such as the one a
// hand-off shows: its body is hashed as given.
func StepUpBoundHash(r StepUpRequest) (string, error) {
	if r.Workspace == "" || r.Method == "" || r.Route == "" {
		return "", errors.New("kelso: step-up request needs a workspace, a method and a route")
	}
	params := map[string]any{}
	for k, v := range r.Params {
		params[k] = v
	}
	doc := map[string]any{
		"method":           r.Method,
		"route":            r.Route,
		"params":           params,
		"body":             r.Body,
		"expected_version": nil,
		"workspace":        r.Workspace,
	}
	if r.ExpectedVersion != "" {
		doc["expected_version"] = r.ExpectedVersion
	}
	b, err := jcs.Canonical(doc)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// itemSegment is the path segment that stands for every item of an array in a write-only path (openapi.Item).
const itemSegment = "*"

// digestAt replaces the value at path p in v (an object member, or with itemSegment every array item) by its digest,
// in place.
func digestAt(v any, p []string) error {
	if len(p) == 0 {
		return nil
	}
	switch t := v.(type) {
	case map[string]any:
		x, ok := t[p[0]]
		if !ok || p[0] == itemSegment {
			return nil
		}
		if len(p) > 1 {
			return digestAt(x, p[1:])
		}
		d, err := digestOf(x)
		t[p[0]] = d
		return err
	case []any:
		if p[0] != itemSegment {
			return nil
		}
		for i, x := range t {
			if len(p) > 1 {
				if err := digestAt(x, p[1:]); err != nil {
					return err
				}
				continue
			}
			d, err := digestOf(x)
			if err != nil {
				return err
			}
			t[i] = d
		}
	}
	return nil
}

// digestOf is "sha256:" + base64url(SHA-256(JCS(x))).
func digestOf(x any) (string, error) {
	c, err := jcs.Canonical(x)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return "sha256:" + base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// Step-up challenge states of GET /v1/auth/step-up/{id}.
const (
	StepUpPending   = "pending"   // the passkey step has not been done yet
	StepUpCompleted = "completed" // the browser posted an assertion; it is in Assertion
	StepUpExpired   = "expired"
	StepUpConsumed  = "consumed" // the assertion was already used
)

// StepUpStatus is the state of a step-up challenge the caller requested. Once the user confirmed it in the browser
// hand-off (<base>/step-up/{id}), Assertion holds the assertion to send in Kelso-Step-Up.
type StepUpStatus struct {
	ChallengeID string               `json:"challenge_id"`
	Status      string               `json:"status"`
	Summary     string               `json:"summary"`
	ExpiresAt   time.Time            `json:"expires_at"`
	Assertion   *api.StepUpAssertion `json:"assertion,omitempty"`
}

// ErrStepUpMismatch reports a status or assertion for another challenge than the one asked for.
var ErrStepUpMismatch = errors.New("kelso: step-up status for another challenge")

// StepUpStatus fetches GET /v1/auth/step-up/{id}. The gateway answers 404 to anyone but the principal and token
// family that requested the challenge; a CLI opens step-ups for admin requests, so this asks as AdminHTTPClient does
// (the top-level token while it lasts).
func (c *Client) StepUpStatus(ctx context.Context, id string) (*StepUpStatus, error) {
	return c.stepUpStatus(ctx, c.AdminHTTPClient(ResourceAPI), id)
}

// OwnStepUpStatus is StepUpStatus for a challenge that was requested with the login's own token (API), also while there is a
// top-level one.
func (c *Client) OwnStepUpStatus(ctx context.Context, id string) (*StepUpStatus, error) {
	return c.stepUpStatus(ctx, c.HTTPClient(ResourceAPI), id)
}

func (c *Client) stepUpStatus(ctx context.Context, hc *http.Client, id string) (*StepUpStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint("/v1/auth/step-up/"+url.PathEscape(id)), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, ProblemFrom(resp, body)
	}
	var st StepUpStatus
	if err := json.Unmarshal(body, &st); err != nil || st.Status == "" {
		return nil, errors.New("kelso: malformed step-up status")
	}
	if st.ChallengeID != id || (st.Assertion != nil && st.Assertion.ChallengeId != id) {
		return nil, ErrStepUpMismatch
	}
	if st.Status == StepUpCompleted && st.Assertion == nil {
		return nil, errors.New("kelso: completed step-up without an assertion")
	}
	return &st, nil
}
