package fakes

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
)

// OAuth endpoints of the generic authorization server (HostOAuth). The test manifests point every connector's
// oauth2 variant here.
const (
	OAuthAuthorizePath = "/authorize"
	OAuthTokenPath     = "/token"
)

// Client is an OAuth client registered at the authorization server.
type Client struct {
	ID           string
	Secret       string   // empty for a public client
	Service      string   // which fake the issued tokens are for
	Scopes       []string // scopes the client may request
	RedirectURIs []string // exact matches; empty accepts any redirect URI (then the token request must repeat it)
	RequirePKCE  bool     // refuse authorization requests without an S256 code_challenge
	Account      string   // the account that consents by default (login_hint may pick another known one)
	// NoExpiry issues access tokens that don't expire and no refresh token, like a GitHub OAuth app with "Expire user
	// access tokens" off. Otherwise tokens live AccessTTL and come with a rotating refresh token (that option on).
	NoExpiry bool
	// CommaScopes: the scope parameter is a comma-separated list and white space is no separator (Linear), so
	// "read read,write" asks for the scopes "read read" and "write" and is refused. Granted scopes are answered
	// space-separated, as Linear answers them.
	CommaScopes bool
	// UserScopes, when set, makes the client a Slack v2 app: user scopes are asked in user_scope and
	// checked against it, and the code exchange answers the user token under authed_user. A bot token is answered
	// at the top level too when scope asks for bot scopes or BotWithUser is set (the app also has a bot user).
	UserScopes  []string
	BotWithUser bool
	// HeldUserScopes are user scopes an earlier authorization of the same app and user granted: Slack adds them
	// to every later user token of that app and user, whatever user_scope asks.
	HeldUserScopes []string
	// OmitScopes leaves the granted scopes out of a Slack answer.
	OmitScopes bool
	// JSONBody: the token endpoint takes a JSON object with client_secret_basic and refuses a form (Notion).
	JSONBody bool
	// NoScopes: the service has no scopes. A scope parameter is refused, a token gets everything in Scopes (what the app
	// may do is set at the service) and the token answer names no scope (Notion).
	NoScopes bool
	// RefreshRedirect: a renewal must name the redirect URI of the authorization request, as GitLab documents.
	RefreshRedirect bool
	// RefreshReplay permits recovery of a lost rotating-token answer for this fixed window.
	RefreshReplay time.Duration
	// ScopePrefix, when set, is put before the scopes of a token answer, which are then in lower case, without
	// offline_access; and only a sign-in that asked for offline_access gets a refresh token (Microsoft).
	ScopePrefix string
}

// Fixture clients. Confidential ones have canary secrets.
var (
	GitHubClient = Client{ID: "kelso-test-github", Secret: canary.ClientSecret("github"), Service: ServiceGitHub,
		Scopes: []string{"repo", "read:org"}, RequirePKCE: true, Account: GitHubLogin}
	SlackClient = Client{ID: "kelso-test-slack", Secret: canary.ClientSecret("slack"), Service: ServiceSlack,
		Scopes: []string{"channels:read", "channels:history", "groups:read", "groups:history", "chat:write"}, RequirePKCE: true, Account: SlackUserID}
	GoogleClient = Client{ID: "kelso-test-google", Secret: canary.ClientSecret("google"), Service: ServiceGoogle,
		Scopes: []string{ScopeGmailRead, ScopeGmailSend, ScopeGmailModify, ScopeCalendarEvents, ScopeCalendarListRead, ScopeDriveRead, ScopeDrive, ScopeOpenID, ScopeEmail}, RequirePKCE: true, Account: GmailAddress}
	// PublicClient has no secret: the broker must refuse it for connections created over the tunnel (06).
	// SlackUserClient is a Slack v2 app with a bot user that grants user tokens (the slack manifest's oauth_user
	// and oauth_user_read variants). Slack user tokens don't expire unless the app turns on token rotation.
	SlackUserClient = Client{ID: "kelso-test-slack-user", Secret: canary.ClientSecret("slack-user"), Service: ServiceSlack,
		Scopes: []string{"channels:read", "channels:history", "chat:write"}, UserScopes: []string{"channels:read",
			"groups:read", "im:read", "mpim:read", "channels:history", "groups:history", "im:history", "mpim:history",
			"search:read", "reactions:read", "users:read", "chat:write", "reactions:write", "im:write", "mpim:write"},
		BotWithUser: true, NoExpiry: true, RequirePKCE: true, Account: SlackUserID}
	// NotionClient's endpoints are Notion's own (NotionAuthorizePath, NotionTokenPath). Its tokens name no lifetime.
	NotionClient = Client{ID: "kelso-test-notion", Secret: canary.ClientSecret("notion"), Service: ServiceNotion,
		Scopes: notionCapabilities, Account: NotionBotID, JSONBody: true, NoScopes: true}
	// GitLabClient's endpoints are GitLab.com's own (GitLab.handler).
	GitLabClient = Client{ID: "kelso-test-gitlab", Secret: canary.ClientSecret("gitlab"), Service: ServiceGitLab,
		Scopes: []string{GitLabScopeAPI, GitLabScopeReadAPI}, RequirePKCE: true, Account: GitLabUsername,
		RefreshRedirect: true}
	PublicClient = Client{ID: "kelso-test-public", Service: ServiceGitHub, Scopes: []string{"repo"}, RequirePKCE: true, Account: GitHubLogin}
)

// OAuthServer is a generic OAuth 2 authorization server: authorization code with PKCE (S256), refresh with rotation
// (or non-expiring tokens without refresh, per client), client_secret_post and client_secret_basic, RFC 6749 error
// responses. Consent is automatic: /authorize redirects straight back with a code for the client's account (or the
// login_hint account).
type OAuthServer struct {
	tokens *Tokens

	mu        sync.Mutex
	clients   map[string]Client
	codes     map[string]*authCode
	refresh   map[string]*refreshToken
	issued    int
	denyNext  string              // error to answer the next authorization request with
	grantOnly map[string][]string // client id → scopes actually granted (narrower consent)

	// AccessTTL is the lifetime of issued access tokens (default 1h).
	AccessTTL time.Duration
	// RefreshNow controls only the refresh-answer recovery window; nil uses the host clock.
	RefreshNow func() time.Time
	// CodeTTL is the lifetime of authorization codes (default 60s).
	CodeTTL time.Duration
	// OnIssue, when set, runs before the server answers with new tokens, so a test can change something while a token
	// request is under way. It must not call the server.
	OnIssue func()
	// answer adds a service's own fields to a token answer (Slack's MCP sign-in: ok, user_id and team); nil: none.
	answer func(account string, body map[string]any)
}

type authCode struct {
	client, redirect, challenge, account string
	scopes                               []string
	userScopes                           []string // a Slack v2 app's user_scope; nil otherwise
	expires                              time.Time
	used                                 bool
	issued                               []string // tokens issued from it, revoked on code reuse (RFC 6749 4.1.2)
}

type refreshToken struct {
	client, account             string
	scopes                      []string
	redirect                    string // the authorization request's redirect URI
	used                        bool
	replayUntil                 time.Time
	replayAccess, replayRefresh string
}

func newOAuthServer(t *Tokens) *OAuthServer {
	s := &OAuthServer{tokens: t, clients: map[string]Client{}, codes: map[string]*authCode{}, refresh: map[string]*refreshToken{},
		grantOnly: map[string][]string{}, AccessTTL: time.Hour, CodeTTL: time.Minute}
	for _, c := range []Client{GitHubClient, SlackClient, SlackUserClient, GoogleClient, GitLabClient, NotionClient, PublicClient} {
		s.clients[c.ID] = c
	}
	return s
}

// Register adds or replaces a client.
func (s *OAuthServer) Register(c Client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clients[c.ID] = c
}

// DenyNext makes the next authorization request redirect back with error (e.g. "access_denied").
func (s *OAuthServer) DenyNext(oauthError string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.denyNext = oauthError
}

// GrantOnly makes later consents and renewals for a client grant only these scopes, whatever was requested.
func (s *OAuthServer) GrantOnly(clientID string, scopes ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grantOnly[clientID] = scopes
}

// granted is what GrantOnly leaves of scopes. Caller holds s.mu.
func (s *OAuthServer) granted(clientID string, scopes []string) []string {
	only, ok := s.grantOnly[clientID]
	if !ok {
		return scopes
	}
	var narrowed []string
	for _, sc := range scopes {
		if hasAll(only, sc) {
			narrowed = append(narrowed, sc)
		}
	}
	return narrowed
}

// Issued returns how many access tokens the server has issued.
func (s *OAuthServer) Issued() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.issued
}

// AuthorizeURL builds an authorization request URL for tests that play the broker.
func AuthorizeURL(clientID, redirect, state, challenge string, scopes ...string) string {
	q := url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirect}, "state": {state}}
	if challenge != "" {
		q.Set("code_challenge", challenge)
		q.Set("code_challenge_method", "S256")
	}
	if len(scopes) > 0 {
		q.Set("scope", strings.Join(scopes, " "))
	}
	return "https://" + HostOAuth + OAuthAuthorizePath + "?" + q.Encode()
}

// S256 returns the PKCE code challenge of a verifier.
func S256(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func (s *OAuthServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+OAuthAuthorizePath, s.authorize)
	mux.HandleFunc("POST "+OAuthTokenPath, s.token)
	return mux
}

func oauthError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

func (s *OAuthServer) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[q.Get("client_id")]
	if !ok {
		oauthError(w, http.StatusBadRequest, "invalid_client", "unknown client") // never redirect to an unverified URI
		return
	}
	redirect := q.Get("redirect_uri")
	if redirect == "" || (len(c.RedirectURIs) > 0 && !hasAll(c.RedirectURIs, redirect)) {
		oauthError(w, http.StatusBadRequest, "invalid_request", "redirect_uri not registered")
		return
	}
	back := func(params url.Values) {
		u, err := url.Parse(redirect)
		if err != nil {
			oauthError(w, http.StatusBadRequest, "invalid_request", "bad redirect_uri")
			return
		}
		rq := u.Query()
		for k, v := range params {
			rq[k] = v
		}
		if st := q.Get("state"); st != "" {
			rq.Set("state", st)
		}
		u.RawQuery = rq.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound) //nolint:gosec // an authorization server redirects to the client's redirect_uri by design

	}
	if e := s.denyNext; e != "" {
		s.denyNext = ""
		back(url.Values{"error": {e}})
		return
	}
	if q.Get("response_type") != "code" {
		back(url.Values{"error": {"unsupported_response_type"}})
		return
	}
	challenge, method := q.Get("code_challenge"), q.Get("code_challenge_method")
	if (challenge != "" && method != "S256") || (challenge == "" && c.RequirePKCE) {
		back(url.Values{"error": {"invalid_request"}, "error_description": {"PKCE S256 required"}})
		return
	}
	scopes := strings.Fields(q.Get("scope"))
	if c.CommaScopes {
		scopes = nil
		if sc := q.Get("scope"); sc != "" {
			scopes = strings.Split(sc, ",")
		}
	}
	if c.NoScopes {
		if q.Has("scope") {
			back(url.Values{"error": {"invalid_request"}, "error_description": {"no scope parameter"}})
			return
		}
		scopes = c.Scopes
	}
	if !hasAll(c.Scopes, scopes...) {
		back(url.Values{"error": {"invalid_scope"}})
		return
	}
	var userScopes []string
	if c.UserScopes != nil {
		userScopes = strings.FieldsFunc(q.Get("user_scope"), func(r rune) bool { return r == ',' || r == ' ' })
		if !hasAll(c.UserScopes, userScopes...) {
			back(url.Values{"error": {"invalid_scope"}})
			return
		}
	} else if q.Has("user_scope") {
		back(url.Values{"error": {"invalid_request"}, "error_description": {"user_scope is a Slack v2 app's"}})
		return
	}
	scopes = s.granted(c.ID, scopes)
	account := c.Account
	if h := q.Get("login_hint"); h != "" {
		account = h
	}
	code := "code_" + randomHex(16)
	s.codes[code] = &authCode{client: c.ID, redirect: redirect, challenge: challenge, account: account, scopes: scopes,
		userScopes: userScopes, expires: time.Now().Add(s.CodeTTL)}
	back(url.Values{"code": {code}})
}

func (s *OAuthServer) token(w http.ResponseWriter, r *http.Request) {
	f, isJSON, err := tokenParams(r)
	if err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "bad body")
		return
	}
	id, secret, basic := r.BasicAuth()
	if !basic {
		id, secret = f.Get("client_id"), f.Get("client_secret")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[id]
	switch {
	case !ok:
		oauthError(w, http.StatusUnauthorized, "invalid_client", "unknown client")
		return
	case c.Secret == "" && secret != "":
		oauthError(w, http.StatusUnauthorized, "invalid_client", "public client sent a secret")
		return
	case c.Secret != "" && subtle.ConstantTimeCompare([]byte(c.Secret), []byte(secret)) != 1:
		oauthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	case c.JSONBody != isJSON || (c.JSONBody && !basic):
		oauthError(w, http.StatusBadRequest, "invalid_request", "wrong content type or client authentication")
		return
	}
	switch f.Get("grant_type") {
	case "authorization_code":
		ac, ok := s.codes[f.Get("code")]
		if !ok || ac.client != c.ID || time.Now().After(ac.expires) {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "unknown or expired code")
			return
		}
		if ac.used {
			for _, t := range ac.issued {
				s.tokens.Revoke(t)
				delete(s.refresh, t)
			}
			oauthError(w, http.StatusBadRequest, "invalid_grant", "code already used")
			return
		}
		if f.Get("redirect_uri") != ac.redirect {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
			return
		}
		if ac.challenge != "" && S256(f.Get("code_verifier")) != ac.challenge {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
			return
		}
		ac.used = true
		if c.UserScopes != nil {
			s.respondSlack(w, c, ac)
			return
		}
		at, rt := s.issue(c, ac.account, ac.scopes)
		ac.issued = append(ac.issued, at)
		if rt != "" {
			ac.issued = append(ac.issued, rt)
			s.refresh[rt].redirect = ac.redirect
		}
		s.respond(w, c, at, rt, ac.account, ac.scopes)
	case "refresh_token":
		old, ok := s.refresh[f.Get("refresh_token")]
		if !ok || old.client != c.ID {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "unknown, used or revoked refresh token")
			return
		}
		if c.RefreshRedirect && f.Get("redirect_uri") != old.redirect {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
			return
		}
		if old.used {
			replacement := s.refresh[old.replayRefresh]
			if replacement != nil && !replacement.used && s.refreshNow().Before(old.replayUntil) {
				s.respond(w, c, old.replayAccess, old.replayRefresh, old.account, old.scopes)
				return
			}
			oauthError(w, http.StatusBadRequest, "invalid_grant", "unknown, used or revoked refresh token")
			return
		}
		old.used = true
		scopes := s.granted(c.ID, old.scopes)
		at, rt := s.issue(c, old.account, scopes)
		if c.RefreshReplay > 0 {
			old.replayUntil = s.refreshNow().Add(c.RefreshReplay)
			old.replayAccess, old.replayRefresh = at, rt
			old.scopes = slices.Clone(scopes)
		}
		if rt != "" {
			s.refresh[rt].redirect = old.redirect
		}
		s.respond(w, c, at, rt, old.account, scopes)
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "")
	}
}

// tokenParams reads a token request's parameters from a form or from a JSON object of strings.
func tokenParams(r *http.Request) (f url.Values, isJSON bool, err error) {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		err = r.ParseForm()
		return r.PostForm, false, err
	}
	var body map[string]string
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return nil, true, err
	}
	f = url.Values{}
	for k, v := range body {
		f.Set(k, v)
	}
	return f, true, nil
}

// issue creates an access token (shaped like the service's real tokens) and, unless the client's tokens don't expire, a
// refresh token. Caller holds s.mu.
func (s *OAuthServer) issue(c Client, account string, scopes []string) (access, refresh string) {
	s.issued++
	if s.OnIssue != nil {
		s.OnIssue()
	}
	name := fmt.Sprintf("%s-%d", c.ID, s.issued)
	switch c.Service {
	case ServiceGitHub:
		access = canary.GitHubOAuth(name)
	case ServiceSlack:
		access = canary.SlackUser(name)
		if account == SlackBotUserID {
			access = canary.SlackBot(name)
		}
	case ServiceGoogle:
		access = canary.GoogleAccess(name)
	default:
		access = canary.New(name)
	}
	if c.NoExpiry {
		s.tokens.Add(access, Grant{Service: c.Service, Account: account, Scopes: scopes, Bot: c.Service == ServiceSlack && account == SlackBotUserID, Expires: time.Now().AddDate(10, 0, 0), Client: c.ID})
		return access, ""
	}
	refresh = canary.Refresh(name)
	s.tokens.Add(access, Grant{Service: c.Service, Account: account, Scopes: scopes, Bot: c.Service == ServiceSlack && account == SlackBotUserID, Expires: time.Now().Add(s.AccessTTL), Client: c.ID})
	s.refresh[refresh] = &refreshToken{client: c.ID, account: account, scopes: scopes}
	return access, refresh
}

// githubRefreshTTL is how long GitHub's refresh tokens for expiring user access tokens live (about six months).
const githubRefreshTTL = 15897600 * time.Second

func (s *OAuthServer) respond(w http.ResponseWriter, c Client, access, refresh, account string, scopes []string) {
	w.Header().Set("Cache-Control", "no-store")
	body := map[string]any{"access_token": access, "token_type": "Bearer", "scope": strings.Join(scopes, " ")}
	if c.NoScopes {
		delete(body, "scope")
	}
	if c.ScopePrefix != "" {
		var named []string
		for _, s := range scopes {
			if s != scopeOffline {
				named = append(named, c.ScopePrefix+strings.ToLower(s))
			}
		}
		body["scope"] = strings.Join(named, " ")
		if !slices.Contains(scopes, scopeOffline) {
			refresh = ""
		}
	}
	if s.answer != nil {
		s.answer(account, body)
	}
	if refresh != "" {
		if c.Service != ServiceNotion { // Notion's answer has no expires_in: a token is renewed when it is refused
			body["expires_in"] = int(s.AccessTTL / time.Second)
		}
		body["refresh_token"] = refresh
		if c.Service == ServiceGitHub { // GitHub also says when the refresh token lapses; clients may ignore it
			body["refresh_token_expires_in"] = int(githubRefreshTTL / time.Second)
		}
	}
	writeJSON(w, http.StatusOK, body)
}

// respondSlack answers a Slack v2 app's code exchange (oauth.v2.access): the bot token at the top level when bot
// scopes were asked (or the app has a bot user), the user token under authed_user when user scopes were. Caller
// holds s.mu.
func (s *OAuthServer) respondSlack(w http.ResponseWriter, c Client, ac *authCode) {
	s.issued++
	body := map[string]any{"ok": true, "app_id": "A0KELSOAPP", "team": map[string]any{"id": SlackTeamID, "name": "Kelso Test"}}
	if len(ac.scopes) > 0 || c.BotWithUser {
		bot, refresh := s.issue(c, SlackBotUserID, ac.scopes)
		if refresh != "" {
			body["refresh_token"], body["expires_in"] = refresh, int(s.AccessTTL/time.Second)
			ac.issued = append(ac.issued, refresh)
		}
		ac.issued = append(ac.issued, bot)
		body["access_token"], body["token_type"], body["scope"] = bot, "bot", strings.Join(ac.scopes, ",")
		body["bot_user_id"] = SlackBotUserID
	}
	if len(ac.userScopes) > 0 {
		granted := slices.Clone(ac.userScopes)
		for _, h := range c.HeldUserScopes {
			if !slices.Contains(granted, h) {
				granted = append(granted, h)
			}
		}
		user, refresh := s.issue(c, ac.account, granted)
		ac.issued = append(ac.issued, user)
		body["authed_user"] = map[string]any{"id": ac.account, "scope": strings.Join(granted, ","),
			"access_token": user, "token_type": "user"}
		if c.OmitScopes {
			delete(body["authed_user"].(map[string]any), "scope")
		}
		if refresh != "" {
			body["authed_user"].(map[string]any)["refresh_token"] = refresh
			body["authed_user"].(map[string]any)["expires_in"] = int(s.AccessTTL / time.Second)
			ac.issued = append(ac.issued, refresh)
		}
	} else {
		body["authed_user"] = map[string]any{"id": ac.account}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, body)
}

func (s *OAuthServer) refreshNow() time.Time {
	if s.RefreshNow != nil {
		return s.RefreshNow()
	}
	return time.Now()
}
