package kelso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/sdk/go/dpop"
)

// maxTokenBody bounds token endpoint responses.
const maxTokenBody = 64 << 10

// tokenResult is a parsed token endpoint response.
type tokenResult struct {
	Access  AccessToken
	Refresh string
	Session string
}

type tokenJSON struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
	Session      string `json:"kelso_session"`
}

// tokenRequest posts a form to the token endpoint with a DPoP proof, answering one use_dpop_nonce challenge
// (RFC 9449 section 8). The response must be a DPoP-bound token: a Bearer token would mean the binding was dropped.
func (c *Client) tokenRequest(ctx context.Context, form url.Values) (*tokenResult, error) {
	return c.tokenRequestProved(ctx, form, c.key, "")
}

// tokenRequestProved posts to the token endpoint with a DPoP proof by key; accessToken, when set, becomes the proof's
// ath (a token exchange proves the subject token's key over the subject token).
func (c *Client) tokenRequestProved(ctx context.Context, form url.Values, key *dpop.Key, accessToken string) (*tokenResult, error) {
	resp, err := c.postProved(ctx, "/oauth2/token", form, key, accessToken)
	if err != nil {
		return nil, err
	}
	var tj tokenJSON
	err = json.NewDecoder(io.LimitReader(resp.Body, maxTokenBody)).Decode(&tj)
	_ = resp.Body.Close()
	if err != nil {
		return nil, errors.New("kelso: malformed token response")
	}
	if tj.AccessToken == "" || tj.ExpiresIn <= 0 {
		return nil, errors.New("kelso: token response without an access token")
	}
	if !strings.EqualFold(tj.TokenType, "DPoP") {
		return nil, errors.New("kelso: the gateway issued a token that is not DPoP-bound")
	}
	return &tokenResult{
		Access: AccessToken{
			Token:  tj.AccessToken,
			Type:   "DPoP",
			Expiry: c.now().Add(time.Duration(tj.ExpiresIn) * time.Second),
			Scope:  tj.Scope,
		},
		Refresh: tj.RefreshToken,
		Session: tj.Session,
	}, nil
}

// postProved posts a form to an authorization server endpoint with a DPoP proof by key, answering one use_dpop_nonce
// challenge (RFC 9449 section 8). It returns the 200 response, or the OAuth error of any other.
func (c *Client) postProved(ctx context.Context, path string, form url.Values, key *dpop.Key, accessToken string) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		resp, err := c.postForm(ctx, path, form, key, accessToken)
		if err != nil {
			return nil, err
		}
		if n := resp.Header.Get("DPoP-Nonce"); n != "" {
			c.setNonce("as", n)
		}
		if resp.StatusCode == http.StatusOK {
			return resp, nil
		}
		oe := parseOAuthError(resp)
		_ = resp.Body.Close()
		if oe.Code == "use_dpop_nonce" && attempt == 0 && resp.Header.Get("DPoP-Nonce") != "" {
			continue
		}
		return nil, oe
	}
}

// postForm posts a form to an OAuth endpoint, with a DPoP proof by proofKey when it is set (ath over accessToken
// when that is set).
func (c *Client) postForm(ctx context.Context, path string, form url.Values, proofKey *dpop.Key, accessToken string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(path), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("kelso: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	c.decorate(req)
	if proofKey != nil {
		proof, err := proofKey.Proof(http.MethodPost, req.URL, accessToken, c.nonce("as"), c.now())
		if err != nil {
			return nil, err
		}
		req.Header.Set("DPoP", proof)
	}
	if r, ok := ctx.Value(renewalKey{}).(*renewal); ok {
		r.guard(req)
	}
	resp, err := c.oauth.Do(req)
	if err != nil {
		return nil, fmt.Errorf("kelso: %s: %w", path, err)
	}
	return resp, nil
}

// DeviceAuthorization is the RFC 8628 device authorization response.
type DeviceAuthorization struct {
	AgentPairing            bool   `json:"agent_pairing,omitempty"`
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete,omitempty"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval,omitempty"`
}

// StartDeviceAuthorization begins the device flow (RFC 8628 3.1) for kelso login, proving the client's DPoP key.
func (c *Client) StartDeviceAuthorization(ctx context.Context, scope string) (*DeviceAuthorization, error) {
	return c.startDeviceAuthorization(ctx, scope, nil)
}

// StartAgentPairing starts a browser-confirmed agent login, bound to this machine's own key.
// connection is an optional account offered beside all of the approving person's personal accounts.
func (c *Client) StartAgentPairing(ctx context.Context, name, machine, connection string) (*DeviceAuthorization, error) {
	form := url.Values{"agent_name": {name}, "agent_machine": {machine}}
	if connection != "" {
		form.Set("agent_connection", connection)
	}
	da, err := c.startDeviceAuthorization(ctx, "ops:read ops:write catalog:read approvals:wait", form)
	if err != nil {
		return nil, err
	}
	if !da.AgentPairing {
		return nil, errors.New("kelso: this gateway does not support agent pairing; no login was collected")
	}
	return da, nil
}

func (c *Client) startDeviceAuthorization(ctx context.Context, scope string, form url.Values) (*DeviceAuthorization, error) {
	if form == nil {
		form = url.Values{}
	}
	form.Set("client_id", c.clientID)
	if scope != "" {
		form.Set("scope", scope)
	}
	// The device's key is bound from the start (RFC 9449 section 10): the gateway refuses kelso's clients without it.
	resp, err := c.postProved(ctx, "/oauth2/device_authorization", form, c.key, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var da DeviceAuthorization
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxTokenBody)).Decode(&da); err != nil {
		return nil, errors.New("kelso: malformed device authorization response")
	}
	if da.DeviceCode == "" || da.UserCode == "" || da.VerificationURI == "" || da.ExpiresIn <= 0 {
		return nil, errors.New("kelso: incomplete device authorization response")
	}
	if da.Interval <= 0 {
		da.Interval = 5
	}
	return &da, nil
}

// Sleeper waits for d or until ctx is done. Tests replace it.
type Sleeper func(ctx context.Context, d time.Duration) error

// SleepContext is the default Sleeper.
func SleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Device flow errors.
var (
	ErrDeviceDenied  = errors.New("kelso: the sign-in request was denied")
	ErrDeviceExpired = errors.New("kelso: the sign-in code expired; run the command again")
)

// PollDeviceToken polls the token endpoint until the user approves or denies the device authorization, honouring
// interval and slow_down (RFC 8628 3.5), and stores the resulting tokens (for ResourceAPI). sleep may be nil.
func (c *Client) PollDeviceToken(ctx context.Context, da *DeviceAuthorization, sleep Sleeper) error {
	if sleep == nil {
		sleep = SleepContext
	}
	if c.store == nil {
		return errors.New("kelso: no token store")
	}
	interval := time.Duration(da.Interval) * time.Second
	deadline := c.now().Add(time.Duration(da.ExpiresIn) * time.Second)
	for {
		if !c.now().Before(deadline) {
			return ErrDeviceExpired
		}
		if err := sleep(ctx, interval); err != nil {
			return err
		}
		tr, err := c.tokenRequest(ctx, url.Values{
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"device_code": {da.DeviceCode},
			"client_id":   {c.clientID},
			"resource":    {c.ResourceURI(ResourceAPI)},
		})
		var oe *OAuthError
		switch {
		case err == nil:
			return c.store.Update(ctx, func(*Tokens) (*Tokens, error) {
				return &Tokens{
					Refresh: tr.Refresh,
					Access:  map[string]AccessToken{ResourceAPI: tr.Access},
					Session: tr.Session,
				}, nil
			})
		case errors.As(err, &oe) && oe.Code == "authorization_pending":
		case errors.As(err, &oe) && oe.Code == "slow_down":
			interval += 5 * time.Second
		case errors.As(err, &oe) && oe.Code == "access_denied":
			return ErrDeviceDenied
		case errors.As(err, &oe) && oe.Code == "expired_token":
			return ErrDeviceExpired
		default:
			return err
		}
	}
}

// Revoke revokes the refresh token, the families exchanged from it for other resources and every top-level access and
// refresh token (RFC 7009), which ends their token families at the gateway, and clears the store. Without this a top-level session would stay usable until it ends. It tries every token even when one fails, and then returns the joined errors without clearing
// the store.
func (c *Client) Revoke(ctx context.Context) error {
	if c.store == nil {
		return nil
	}
	return c.store.Update(ctx, func(t *Tokens) (*Tokens, error) {
		if t != nil {
			// Every token is tried, the device's refresh token always: one failure must not leave the 30-day device
			// family live because a 15-minute top token couldn't be revoked.
			var errs []error
			for _, resource := range slices.Sorted(maps.Keys(t.Top)) {
				if err := c.revoke(ctx, t.Top[resource].Token, "access_token"); err != nil {
					errs = append(errs, fmt.Errorf("top-level token for %s: %w", resource, err))
				}
			}
			for _, resource := range slices.Sorted(maps.Keys(t.TopRefresh)) {
				if err := c.revoke(ctx, t.TopRefresh[resource], "refresh_token"); err != nil {
					errs = append(errs, fmt.Errorf("top-level session for %s: %w", resource, err))
				}
			}
			for _, resource := range slices.Sorted(maps.Keys(t.Exchanged)) {
				if err := c.revoke(ctx, t.Exchanged[resource], "refresh_token"); err != nil {
					errs = append(errs, fmt.Errorf("exchanged family for %s: %w", resource, err))
				}
			}
			if err := c.revoke(ctx, t.Refresh, "refresh_token"); err != nil {
				errs = append(errs, fmt.Errorf("refresh token: %w", err))
			}
			if err := errors.Join(errs...); err != nil {
				return nil, err
			}
		}
		c.mu.Lock()
		c.cache = map[string]AccessToken{}
		c.mu.Unlock()
		return nil, nil
	})
}

// revoke posts one token to the revocation endpoint; an empty token is skipped.
func (c *Client) revoke(ctx context.Context, token, hint string) error {
	if token == "" {
		return nil
	}
	resp, err := c.postForm(ctx, "/oauth2/revoke", url.Values{
		"token": {token}, "token_type_hint": {hint}, "client_id": {c.clientID},
	}, nil, "")
	if err != nil {
		return err
	}
	drain(resp)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("kelso: revoke: HTTP %d", resp.StatusCode)
	}
	return nil
}
