package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// MaxTokenResponse bounds a token endpoint's answer.
const MaxTokenResponse = 64 << 10

// Errors of a token request. They carry an OAuth error code at most, never a token, a code or a secret.
var (
	// ErrRefused: the authorization server refused (an OAuth error answer, HTTP 200 with an error field as GitHub
	// sends, Slack's ok:false, or no access token). The refresh token or code is spent or invalid; retrying the same
	// request is pointless.
	ErrRefused = errors.New("oauth: the authorization server refused")
	// ErrTransport: the request may or may not have reached the server, or its answer was lost or malformed. A
	// single-use refresh token may be spent or still good; Refresh tries it again, at most once per wait.
	ErrTransport = errors.New("oauth: token request failed")
	// ErrFence: the token URL is not inside the connection's "oauth" fence; nothing was sent.
	ErrFence = errors.New("oauth: token url outside the connection's oauth fence")
)

// unreachableError is ErrTransport for a request that never left: no connection to the host came about.
type unreachableError struct{ u *state.Unreachable }

func (e *unreachableError) Error() string   { return e.u.Error() }
func (e *unreachableError) Unwrap() []error { return []error{ErrTransport, e.u} }

// unreachable is the refusal of a sign-in step whose err is an unreachableError, else nil. Its reason may be shown and
// logged: do's target and its fixed words are all it holds.
func unreachable(err error) error {
	if e, ok := errors.AsType[*unreachableError](err); ok {
		return refusal(grant.RefusalEndpointUnreachable, e.Error()+state.UnreachableHint)
	}
	return nil
}

// do sends req. When no connection to its host came about, the error is an unreachableError that names target; the error
// of the dial itself stays out, since it names addresses of the broker's network.
func (m *Manager) do(req *http.Request, target string) (*http.Response, error) {
	var connected atomic.Bool // the transport dials in a goroutine of its own
	ctx := req.Context()
	resp, err := m.c.HTTP.Do(req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		// The transport tries again by itself when a kept connection turns out closed; only the last try counts.
		GetConn:           func(string) { connected.Store(false) },
		TLSHandshakeStart: func() { connected.Store(true) },
		GotConn:           func(httptrace.GotConnInfo) { connected.Store(true) },
	})))
	if err == nil || connected.Load() || errors.Is(err, netguard.ErrBlocked) || errors.Is(ctx.Err(), context.Canceled) {
		return resp, err
	}
	return nil, &unreachableError{&state.Unreachable{Target: target, Cause: dialCause(err)}}
}

// dialCause says in fixed words why no connection came about.
func dialCause(err error) string {
	if de, ok := errors.AsType[*net.DNSError](err); ok {
		if de.IsNotFound {
			return "the host name doesn't resolve"
		}
		return "the host name could not be looked up"
	}
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "no route to the host"
	case errors.As(err, &ne) && ne.Timeout():
		return "connect timeout"
	}
	return "connect failed"
}

// refusedError is ErrRefused with a code of our own (errorCode) and, for an answer without one, its HTTP status (400 or 401; 0 otherwise).
type refusedError struct {
	code   string
	status int
}

func (e *refusedError) Error() string {
	if e.code == "" {
		return ErrRefused.Error()
	}
	return ErrRefused.Error() + ": " + e.code
}

func (e *refusedError) Unwrap() error { return ErrRefused }

// tokenAnswer is a token endpoint answer, decoded leniently: providers differ in field types.
type tokenAnswer struct {
	AccessToken  string          `json:"access_token"`
	TokenType    string          `json:"token_type"`
	RefreshToken string          `json:"refresh_token"`
	ExpiresIn    json.RawMessage `json:"expires_in"`
	Scope        *string         `json:"scope"`  // nil when the answer has none, or null
	AppID        string          `json:"app_id"` // Slack
	Error        string          `json:"error"`
	OK           *bool           `json:"ok"` // Slack: HTTP 200 with ok:false on errors
}

// issued is a successful token answer.
type issued struct {
	tokens  Tokens
	expires time.Time // zero when the server named no lifetime
	scopes  []string  // nil when the answer doesn't name them, empty when it names none (brokerlocal.ScopesOf)
	secrets []string  // what was sent and received that no scope may show (shownScopes)
	app     store.App // the client the service accepted, and the app id its answer names (serviceApp)
	account string    // the account the answer names at the asked pointers (identity); "" when none was asked or found
}

// grantedOr is the scopes the answer names, or def when it doesn't: the requested ones at a sign-in (RFC 6749 5.1),
// the previous ones at a renewal (6).
func (is issued) grantedOr(def []string) []string {
	if is.scopes == nil {
		return def
	}
	return is.scopes
}

// maxScopeName is the longest name of an MCP server's scope that is kept. Names that are a URL are the longest.
const maxScopeName = 128

// minSecretPart is the shortest name that is withheld for being a part of a secret. A shorter one ("mcp" of "mcp_...") is
// there by chance or as a prefix, and tells nothing of it.
const minSecretPart = 8

// shownScopes is what is kept of granted, which the service wrote or an earlier answer left. Those of an MCP server's own
// sign-in have no list, so there a name must look like one and share nothing with a secret; asked are the names the caller
// gave, which are no news to anybody.
func (is issued) shownScopes(mf manifest.Manifest, mcp bool, asked, granted []string) []string {
	if !mcp {
		return mf.ShownScopes(granted)
	}
	return manifest.ScopesWithin(granted, func(s string) bool {
		return mf.KnowsScope(s) || slices.Contains(asked, s) || scopeName(s) && !slices.ContainsFunc(is.secrets, func(secret string) bool {
			return secret != "" && (strings.Contains(s, secret) || len(s) >= minSecretPart && strings.Contains(secret, s))
		})
	})
}

// scopeName reports whether s has the form of a scope's name: letters, digits and . _ : / * + -, beginning with one of the
// first two or *.
func scopeName(s string) bool {
	if s == "" || len(s) > maxScopeName {
		return false
	}
	for i, c := range []byte(s) {
		word := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '*'
		if !word && (i == 0 || !strings.ContainsRune("._:/+-", rune(c))) {
			return false
		}
	}
	return true
}

// identity asks a token answer who signed in: JSON pointers into it, one per account.id pointer (manifest
// mcp.identity), read as the account probe reads its answer (verify.AccountID).
type identity struct {
	pointers []string
	lower    bool
}

// app is the OAuth client: id and secret from the connection's "app" slot.
type app struct {
	id   string
	cred store.Credential
}

// serviceApp is the app id that a token answer names, where the service documents one: Slack. Of any other service, or in
// another form, it is nothing.
func serviceApp(rec brokerlocal.ConnectionRecord, id string) string {
	upper := func(r rune) bool { return r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' }
	if rec.Connector != "slack" || len(id) > 32 || strings.ContainsFunc(id, func(r rune) bool { return !upper(r) }) {
		return ""
	}
	return id
}

// tokenRequest posts a token request to the variant's token URL after checking it against the record's "oauth" fence,
// and decodes the answer. The client secret goes in the body or a Basic header as the manifest says; h holds the
// manifest's fixed headers, which the token endpoint gets as every request of the connector does.
func (m *Manager) tokenRequest(ctx context.Context, rec brokerlocal.ConnectionRecord, o *manifest.OAuth, h *manifest.Headers, a app, form url.Values) (issued, error) {
	t, err := netguard.ParseURL(o.TokenURL)
	if err != nil || !brokerlocal.InFence(rec.Fence[brokerlocal.SlotOAuth], t) {
		return issued{}, ErrFence
	}
	is, err := m.postToken(ctx, t, o, h, a, form, identity{})
	is.app.ID = serviceApp(rec, is.app.ID)
	return is, err
}

// postToken posts a token request to t, whose fence the caller checked. ClientAuth "none" (a public client, whose
// client_id the form already holds) sends no secret.
func (m *Manager) postToken(ctx context.Context, t netguard.Target, o *manifest.OAuth, h *manifest.Headers, a app, form url.Values, who identity) (issued, error) {
	var secret []byte
	if o.ClientAuth != "none" {
		var err error
		if secret, err = a.cred.SecretFor("https://" + t.Authority()); err != nil {
			return issued{}, ErrFence // it was entered for the servers of the oauth fence alone
		}
	}
	switch o.ClientAuth {
	case "basic", "none":
	default: // "post"
		form.Set("client_id", a.id)
		form.Set("client_secret", string(secret))
	}
	body, contentType, err := tokenBody(o, form)
	if err != nil {
		return issued{}, ErrTransport
	}
	defer clearString(&body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.String(), strings.NewReader(body))
	if err != nil {
		return issued{}, ErrTransport
	}
	for _, f := range manifest.FixedHeaderList(h) {
		req.Header.Set(f[0], f[1])
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", m.c.UserAgent)
	if o.ClientAuth == "basic" {
		// RFC 6749 2.3.1: both parts form-urlencoded before Basic encoding.
		req.SetBasicAuth(url.QueryEscape(a.id), url.QueryEscape(string(secret)))
	}
	resp, err := m.do(req, "https://"+t.Authority())
	if err != nil {
		if _, ok := errors.AsType[*unreachableError](err); ok {
			return issued{}, err
		}
		return issued{}, ErrTransport
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxTokenResponse+1))
	if err != nil || len(raw) > MaxTokenResponse {
		return issued{}, ErrTransport
	}
	defer clear(raw)
	ans, jerr := decodeAnswer(raw, o, form.Get("grant_type") == "authorization_code")
	defer clearString(&ans.AccessToken)
	defer clearString(&ans.RefreshToken)
	switch {
	case jerr == nil && ans.Error != "":
		return issued{}, &refusedError{code: errorCode(ans.Error)}
	case jerr == nil && ans.OK != nil && !*ans.OK:
		return issued{}, &refusedError{}
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized:
		return issued{}, &refusedError{status: resp.StatusCode}
	case resp.StatusCode < 200 || resp.StatusCode > 299 || jerr != nil:
		return issued{}, ErrTransport
	case ans.AccessToken == "":
		return issued{}, &refusedError{code: "no_access_token"}
	}
	out := issued{app: store.App{Client: a.id, ID: ans.AppID}, tokens: Tokens{Access: []byte(ans.AccessToken), Type: plain(ans.TokenType, 32)},
		secrets: []string{ans.AccessToken, ans.RefreshToken, string(secret), form.Get("code"), form.Get("code_verifier"), form.Get("refresh_token")}}
	if ans.RefreshToken != "" {
		out.tokens.Refresh = []byte(ans.RefreshToken)
	}
	if secs, ok := expiresIn(ans.ExpiresIn); ok {
		out.expires = m.c.Now().Add(time.Duration(secs) * time.Second).Truncate(time.Second)
	}
	if ans.Scope != nil {
		out.scopes = o.Granted(splitScopes(*ans.Scope))
	}
	if len(who.pointers) > 0 {
		if id, ok := verify.AccountID(raw, who.pointers, who.lower); ok && !strings.Contains(id, ans.AccessToken) &&
			(ans.RefreshToken == "" || !strings.Contains(id, ans.RefreshToken)) {
			out.account = id
		}
	}
	return out, nil
}

// tokenBody encodes a token request's parameters as the variant's token_body says, and names the content type.
func tokenBody(o *manifest.OAuth, form url.Values) (body, contentType string, err error) {
	if o.TokenBody != manifest.TokenBodyJSON {
		return form.Encode(), "application/x-www-form-urlencoded", nil
	}
	obj := make(map[string]string, len(form))
	for k := range form {
		obj[k] = form.Get(k)
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return "", "", err
	}
	defer clear(b)
	return string(b), "application/json", nil
}

// expiresIn reads expires_in as a JSON number or a numeric string, 1 s to 10 years.
func expiresIn(raw json.RawMessage) (int64, bool) {
	s := strings.Trim(string(bytes.TrimSpace(raw)), `"`)
	if s == "" || s == "null" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > 10*365*24*3600 {
		return 0, false
	}
	return n, true
}

// splitScopes splits a scope string on spaces (RFC 6749) and commas (GitHub), dropping empties and duplicates. It never
// returns nil: a string without a scope grants none. What isn't printable, or is too much, counts as manifest.OtherScopes.
func splitScopes(s string) []string {
	out := []string{}
	seen := map[string]bool{}
	for f := range strings.FieldsFuncSeq(s, func(r rune) bool { return r == ' ' || r == ',' }) {
		if f = plain(f, 256); f == "" || len(out) >= 64 {
			f = manifest.OtherScopes
		}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

// errorCode returns the known code that a token endpoint's error is, or "unknown". A service can write anything there, also
// the token it was sent, and the code is shown and kept with the refusal.
func errorCode(s string) string {
	if i := slices.Index(knownErrors, s); i >= 0 {
		return knownErrors[i]
	}
	return "unknown"
}

// plain keeps printable ASCII up to n bytes and drops the value otherwise.
func plain(s string, n int) string {
	if len(s) > n {
		return ""
	}
	for _, c := range s {
		if c < 0x21 || c > 0x7e {
			return ""
		}
	}
	return s
}

// clearString drops the reference to a string holding a secret. Go strings are immutable, so the bytes can't be
// zeroed; dropping the reference lets the collector reclaim them sooner and keeps them out of later accidental
// use.
func clearString(s *string) { *s = "" }

// variantOAuth returns the manifest's OAuth 2 variant.
func variantOAuth(m manifest.Manifest) (*manifest.OAuth, error) {
	for _, v := range m.Auth.Variants {
		if v.Kind == manifest.AuthOAuth2 && v.OAuth != nil {
			return v.OAuth, nil
		}
	}
	return nil, fmt.Errorf("oauth: connector %q has no oauth2 variant", m.ID)
}
