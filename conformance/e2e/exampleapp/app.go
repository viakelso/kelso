// Package exampleapp is a test-only example client for the end-to-end tests (conformance/e2e/apps).
// It is not shipped. It behaves as a third-party app on kelso does (ADR-0031, 23 Events and
// watches): it authenticates with private_key_jwt and DPoP-bound tokens (conformance/testkit/appclient), signs a
// user in with the authorization code flow, keeps its own subscriptions, creates watches on the user's connections,
// consumes its subscriptions by long-poll or SSE (acking only what it has recorded), acts back with ops, and mints an
// agent per task with kelso_taint_from naming what it hands over.
//
// An App is registered by an admin from JWKS (the test harness runs `kelso-gateway admin apps add`), then signed in
// with SignIn, whose Consenter plays the user on kelso's consent page.
package exampleapp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/conformance/testkit/appclient"
	"viakelso.com/kelso/sdk/go/api"
)

// Scopes are what the app asks for: it reads and writes through ops, watches and reads events, sees the approvals
// its writes raise and mints agents.
var Scopes = []string{"ops:read", "ops:write", "events:read", "events:watch", "approvals:read", "agents:mint"}

// Consenter answers an authorization request as the signed-in user on kelso's consent page and returns where the
// browser is sent back to (the app's redirect URI with code, state and iss, or an error).
type Consenter func(authorizeURL string) (redirect string, err error)

// App is one example app installation acting for one user. It is safe for concurrent use.
type App struct {
	App    *appclient.App
	Issuer string
	HTTP   *http.Client // without the token tap: the agents' requests and the exchange
	tap    *tokenTap

	mu     sync.Mutex
	events map[string]Event // by subscription, then by event id: subscription + "\x00" + id
	order  []Event          // every distinct event received, in order of arrival
	deliv  map[string]int   // deliveries per subscription + event id (at-least-once makes this ≥ 1)
	notify chan struct{}    // closed and replaced when an event arrives

	retries   int    // failures Consume went on after
	lastRetry string // the last of them
}

// RedirectURI is the app's registered redirect URI. The app never serves it: the consent answer names it with
// the code, and the test hands that answer to SignIn.
const RedirectURI = "https://app.invalid/callback"

// New returns an app for the gateway at issuer, with fresh keys; hc must trust the gateway's certificate and should
// have no overall timeout (Client.Timeout would cut SSE streams and long-polls): the app bounds each request with
// its context.
func New(issuer string, hc *http.Client) (*App, error) {
	if hc == nil {
		hc = http.DefaultClient
	}
	tapped, t := tap(hc)
	a, err := appclient.New(issuer, RedirectURI, tapped)
	if err != nil {
		return nil, err
	}
	return &App{App: a, Issuer: strings.TrimRight(issuer, "/"), HTTP: hc, tap: t, events: map[string]Event{},
		deliv: map[string]int{}, notify: make(chan struct{})}, nil
}

// JWKS is the app's public key set, for its registration.
func (b *App) JWKS() json.RawMessage { return b.App.JWKS() }

// SetClientID sets the client id the registration gave.
func (b *App) SetClientID(id string) { b.App.ClientID = id }

// ClientID is the app's client id (app_…).
func (b *App) ClientID() string { return b.App.ClientID }

// SignIn runs the authorization code flow for scope (Scopes when empty): consent answers it as the user.
func (b *App) SignIn(ctx context.Context, scope string, consent Consenter) error {
	if scope == "" {
		scope = strings.Join(Scopes, " ")
	}
	f := b.App.Authorize(scope)
	redirect, err := consent(f.URL)
	if err != nil {
		return fmt.Errorf("consent: %w", err)
	}
	u, err := url.Parse(redirect)
	if err != nil || !strings.HasPrefix(redirect, RedirectURI+"?") {
		return fmt.Errorf("the consent sent the browser to %q", redirect)
	}
	return b.App.Exchange(ctx, f, u.Query())
}

// Do calls the API with the app's token; a non-2xx answer is an *appclient.ProblemError.
// A request without a deadline in ctx gets DefaultTimeout.
func (b *App) Do(ctx context.Context, method, path string, in, out any) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultTimeout)
		defer cancel()
	}
	return b.App.Do(ctx, method, path, in, out, nil)
}

// DefaultTimeout bounds a request whose context has no deadline.
const DefaultTimeout = time.Minute

// CreateSubscription creates a subscription of the app's chain with the given system event types.
func (b *App) CreateSubscription(ctx context.Context, name string, systemTypes ...string) (api.Subscription, error) {
	in := api.SubscriptionCreate{Name: &name}
	if len(systemTypes) > 0 {
		in.SystemTypes = &systemTypes
	}
	var s api.Subscription
	err := b.Do(ctx, http.MethodPost, "/v1/subscriptions", in, &s)
	return s, err
}

// Watch creates a watch on a connection for events into a subscription of the app's.
func (b *App) Watch(ctx context.Context, sub, connection, kind string, args map[string]any, events []string) (api.Watch, error) {
	in := api.WatchCreate{Connection: connection, Kind: kind, Subscription: sub, Events: events}
	if args != nil {
		a := api.JSONObject(args)
		in.Args = &a
	}
	var w api.Watch
	err := b.Do(ctx, http.MethodPost, "/v1/watches", in, &w)
	return w, err
}

// GetWatch reads a watch of the app's.
func (b *App) GetWatch(ctx context.Context, id string) (api.Watch, error) {
	var w api.Watch
	err := b.Do(ctx, http.MethodGet, "/v1/watches/"+url.PathEscape(id), nil, &w)
	return w, err
}

// OpResult is an op's answer: executed (200, Result) or held for approval (202, Approval).
type OpResult struct {
	Status   int
	Result   *api.CallResult
	Approval string          // the approval id when held
	Raw      json.RawMessage // the answer's body
}

// Held reports whether the call is waiting for an approval.
func (r OpResult) Held() bool { return r.Status == http.StatusAccepted }

// ItemRefs returns the item references the call's screening block names (for kelso_taint_from).
func (r OpResult) ItemRefs() []string {
	if r.Result == nil || r.Result.Screening == nil || r.Result.Screening.Items == nil {
		return nil
	}
	var out []string
	for _, it := range *r.Result.Screening.Items {
		out = append(out, it.Ref)
	}
	return out
}

// Op calls an op on a connection as the app (the user's action in the app, under the app's own token).
func (b *App) Op(ctx context.Context, connection, op string, input any) (OpResult, error) {
	var out json.RawMessage
	err := b.Do(ctx, http.MethodPost, opPath(connection, op), orEmpty(input), &out)
	if err != nil {
		return OpResult{}, err
	}
	// appclient.Do hides the status: an approval in the body marks a held call (202).
	return sortAnswer(op, http.StatusOK, out)
}

func opPath(connection, op string) string {
	return "/v1/connections/" + url.PathEscape(connection) + "/ops/" + url.PathEscape(op)
}

func orEmpty(input any) any {
	if input == nil {
		return map[string]any{}
	}
	return input
}

// sortAnswer reads a 2xx answer of an op: a held call (an approval) or a call result.
func sortAnswer(op string, status int, body []byte) (OpResult, error) {
	r := OpResult{Status: status, Raw: body}
	var held struct {
		Approval *struct {
			ID string `json:"id"`
		} `json:"approval"`
	}
	if json.Unmarshal(body, &held) == nil && held.Approval != nil && held.Approval.ID != "" {
		r.Status, r.Approval = http.StatusAccepted, held.Approval.ID
		return r, nil
	}
	var cr api.CallResult
	if err := json.Unmarshal(body, &cr); err != nil {
		return r, fmt.Errorf("op %s: the answer is not a call result: %w", op, err)
	}
	r.Status, r.Result = http.StatusOK, &cr
	return r, nil
}
