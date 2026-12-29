package kelso

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/url"
)

// LevelTop is the access level of a human at the keyboard after a fresh passkey assertion (05 Access levels). Only
// a top family carries the session-only scopes (admin:*, approvals:decide). It lasts the session length chosen at
// the consent (15 minutes by default); a longer session refreshes its 15-minute access tokens until it ends.
const LevelTop = "top"

// CodeFlow is a pending authorization code request with PKCE S256 (RFC 7636; 05 Authorization server). Keep it
// until the browser comes back to RedirectURI, then pass the callback's query to FinishCodeFlow.
type CodeFlow struct {
	// URL is the authorization request to open in the user's browser.
	URL         string
	RedirectURI string
	Resource    string // ResourceAPI or ResourceMCP
	level       string
	challenge   string
	state       string
	verifier    string
}

// StartCodeFlow builds an authorization request for resource with a fresh PKCE verifier and state, bound to this
// client's DPoP key (dpop_jkt). redirectURI is
// where the browser comes back: for the CLI a loopback URI, http://127.0.0.1:<port>/callback (RFC 8252). level is ""
// (standard) or LevelTop.
func (c *Client) StartCodeFlow(redirectURI, resource, scope, level string) (*CodeFlow, error) {
	if resource != ResourceAPI && resource != ResourceMCP {
		return nil, errors.New("kelso: the code flow needs the resource " + ResourceAPI + " or " + ResourceMCP)
	}
	if redirectURI == "" {
		return nil, errors.New("kelso: the code flow needs a redirect URI")
	}
	f := &CodeFlow{RedirectURI: redirectURI, Resource: resource, level: level, state: random32(), verifier: random32()}
	sum := sha256.Sum256([]byte(f.verifier))
	f.challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {c.clientID},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {f.challenge},
		"code_challenge_method": {"S256"},
		"state":                 {f.state},
		"resource":              {c.ResourceURI(resource)},
		// The code is bound to this client's key (RFC 9449 §10): only a request from the same key redeems it, and
		// the gateway shows the consent only when that key is one of the user's signed-in CLI devices.
		"dpop_jkt": {c.key.Thumbprint()},
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	if level != "" {
		q.Set("kelso_level", level)
	}
	f.URL = c.endpoint("/oauth2/authorize") + "?" + q.Encode()
	return f, nil
}

// Challenge is the flow's PKCE code challenge (S256): kelso login --admin --remote announces it to the gateway
// before it prints the URL.
func (f *CodeFlow) Challenge() string { return f.challenge }

// AddParam adds an extension parameter (such as kelso_ticket) to the authorization request URL.
func (f *CodeFlow) AddParam(name, value string) {
	f.URL += "&" + url.QueryEscape(name) + "=" + url.QueryEscape(value)
}

// ErrCodeFlowMismatch reports a callback that doesn't belong to the request: another state, or another issuer
// (RFC 9207, a mix-up attack).
var ErrCodeFlowMismatch = errors.New("kelso: the authorization response does not match the request")

// FinishCodeFlow checks the callback's query (state, iss, error) and redeems the code with a DPoP proof by this
// client's key. A top-level token goes to its own slot (Tokens.Top), used only through AdminAPI and AdminHTTPClient,
// so ordinary calls keep running as the login (a device stays the device). Otherwise the new access token replaces
// the stored one for the flow's resource, and a refresh token, when the gateway issues one, replaces the stored one.
func (c *Client) FinishCodeFlow(ctx context.Context, f *CodeFlow, callback url.Values) error {
	if c.store == nil {
		return errors.New("kelso: no token store")
	}
	if subtle.ConstantTimeCompare([]byte(callback.Get("state")), []byte(f.state)) != 1 {
		return ErrCodeFlowMismatch
	}
	if iss := callback.Get("iss"); iss != c.BaseURL() {
		return ErrCodeFlowMismatch
	}
	if e := callback.Get("error"); e != "" {
		return &OAuthError{Code: e, Description: callback.Get("error_description")}
	}
	code := callback.Get("code")
	if code == "" {
		return errors.New("kelso: the authorization response has no code")
	}
	tr, err := c.tokenRequest(ctx, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"code_verifier": {f.verifier},
		"redirect_uri":  {f.RedirectURI},
		"client_id":     {c.clientID},
		"resource":      {c.ResourceURI(f.Resource)},
	})
	if err != nil {
		return err
	}
	var replaced string // a top-level session's refresh token this sign-in replaces
	err = c.store.Update(ctx, func(t *Tokens) (*Tokens, error) {
		nt := t.clone()
		if nt == nil {
			nt = &Tokens{}
		}
		if nt.Access == nil {
			nt.Access = map[string]AccessToken{}
		}
		if f.level == LevelTop {
			if nt.Top == nil {
				nt.Top = map[string]AccessToken{}
			}
			nt.Top[f.Resource] = tr.Access
			// A session longer than its access token comes with a refresh token; a new sign-in replaces the last, and
			// the last is revoked below so its family doesn't stay live until it ends.
			if old := nt.TopRefresh[f.Resource]; old != tr.Refresh {
				replaced = old
			}
			delete(nt.TopRefresh, f.Resource)
			if tr.Refresh != "" {
				if nt.TopRefresh == nil {
					nt.TopRefresh = map[string]string{}
				}
				nt.TopRefresh[f.Resource] = tr.Refresh
			}
			return nt, nil
		}
		nt.Access[f.Resource] = tr.Access
		if tr.Refresh != "" {
			nt.Refresh = tr.Refresh
		}
		if tr.Session != "" {
			nt.Session = tr.Session
		}
		return nt, nil
	})
	if err != nil {
		return err
	}
	key := f.Resource
	if f.level == LevelTop {
		key = topSlot + f.Resource
	}
	c.mu.Lock()
	c.cache[key] = tr.Access
	c.mu.Unlock()
	// Best effort: the new session is in place either way, and a revocation that fails leaves the old family to
	// end on its own (at most the admin session's length).
	_ = c.revoke(ctx, replaced, "refresh_token")
	return nil
}

func random32() string {
	var b [32]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails (Go 1.24+)
	return base64.RawURLEncoding.EncodeToString(b[:])
}
