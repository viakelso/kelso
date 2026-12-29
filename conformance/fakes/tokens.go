package fakes

import (
	"sync"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
)

// Services, as used in Grant.Service.
const (
	ServiceGitHub = "github"
	ServiceSlack  = "slack"
	ServiceGoogle = "google"
)

// Fixture accounts. The ids are what each connector's identity probe returns (06 Identity probe).
const (
	GitHubUserID      = 583231 // /user .id of GitHubLogin
	GitHubLogin       = "kelso-octo"
	GitHubOtherUserID = 583232 // a second account, for account_mismatch tests
	GitHubOtherLogin  = "kelso-other"

	SlackTeamID    = "T0KELSO01"
	SlackTeamName  = "Kelso Test"
	SlackUserID    = "U0KELSOUSR"
	SlackBotUserID = "U0KELSOBOT"
	SlackBotID     = "B0KELSOBOT"

	GmailAddress      = "Alice.Tester@example.com" // the profile returns it mixed case; the account id is lower-cased
	GmailOtherAddress = "bob.other@example.com"
)

// Fixture tokens (canaries). Each fake accepts its own; the authorization server issues more at run time.
var (
	GitHubToken      = canary.GitHubPAT("octo")  // GitHubLogin, scopes repo read:org
	GitHubOtherToken = canary.GitHubPAT("other") // GitHubOtherLogin, scope repo
	SlackBotToken    = canary.SlackBot("bot")    // bot user in SlackTeamID
	SlackUserToken   = canary.SlackUser("user")  // SlackUserID in SlackTeamID
	GmailToken       = canary.GoogleAccess("read")
	GmailSendToken   = canary.GoogleAccess("send-only") // no read scope: the profile is refused, userinfo works
	ExpiredToken     = canary.New("expired")            // known to every fake, always expired
)

// Google scopes used by the fixtures.
const (
	ScopeGmailRead = "https://www.googleapis.com/auth/gmail.readonly"
	ScopeGmailSend = "https://www.googleapis.com/auth/gmail.send"
	ScopeOpenID    = "openid"
	ScopeEmail     = "email"
)

// Grant is what a fake knows about an access token.
type Grant struct {
	Service string   // ServiceGitHub, ServiceSlack, ServiceGoogle
	Account string   // GitHub login, Slack user id, or Gmail address
	Scopes  []string // granted scopes
	Bot     bool     // Slack bot token
	Expires time.Time
	Client  string // OAuth client id that obtained it; empty for fixture tokens
}

// Tokens is the registry of access tokens shared by the fakes and the authorization server.
type Tokens struct {
	mu sync.Mutex
	m  map[string]Grant
}

func newTokens() *Tokens {
	t := &Tokens{m: map[string]Grant{}}
	far := time.Now().Add(24 * time.Hour)
	t.m[GitHubToken] = Grant{Service: ServiceGitHub, Account: GitHubLogin, Scopes: []string{"repo", "read:org"}, Expires: far}
	t.m[GitHubOtherToken] = Grant{Service: ServiceGitHub, Account: GitHubOtherLogin, Scopes: []string{"repo"}, Expires: far}
	t.m[SlackBotToken] = Grant{Service: ServiceSlack, Account: SlackBotUserID, Bot: true, Scopes: []string{"channels:read", "channels:history", "groups:read", "chat:write"}, Expires: far}
	t.m[SlackUserToken] = Grant{Service: ServiceSlack, Account: SlackUserID, Scopes: []string{"channels:read", "channels:history", "groups:read", "groups:history"}, Expires: far}
	t.m[GmailToken] = Grant{Service: ServiceGoogle, Account: GmailAddress, Scopes: []string{ScopeGmailRead, ScopeGmailSend, ScopeOpenID, ScopeEmail}, Expires: far}
	t.m[GmailSendToken] = Grant{Service: ServiceGoogle, Account: GmailAddress, Scopes: []string{ScopeGmailSend, ScopeOpenID, ScopeEmail}, Expires: far}
	t.m[ExpiredToken] = Grant{Service: "*", Account: "", Expires: time.Unix(0, 0)}
	return t
}

// Add registers a token.
func (t *Tokens) Add(token string, g Grant) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.m[token] = g
}

// Revoke removes a token; the fakes then answer it as invalid.
func (t *Tokens) Revoke(token string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.m, token)
}

// Expire makes a token expired without removing it.
func (t *Tokens) Expire(token string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if g, ok := t.m[token]; ok {
		g.Expires = time.Unix(0, 0)
		t.m[token] = g
	}
}

// Lookup returns the grant of a valid (known, unexpired, same service) token.
func (t *Tokens) Lookup(service, token string) (Grant, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	g, ok := t.m[token]
	if !ok || token == "" || (g.Service != service && g.Service != "*") || !time.Now().Before(g.Expires) {
		return Grant{}, false
	}
	return g, true
}
