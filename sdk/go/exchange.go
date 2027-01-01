package kelso

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"viakelso.com/kelso/sdk/go/dpop"
)

// Token exchange (RFC 8693; 05 Act chains) constants.
const (
	GrantTokenExchange   = "urn:ietf:params:oauth:grant-type:token-exchange" //nolint:gosec // G101: a grant type URN, not a credential
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"   //nolint:gosec // G101: a token type URN, not a credential
	TokenTypeJWT         = "urn:ietf:params:oauth:token-type:jwt"            //nolint:gosec // G101: a token type URN, not a credential
	// ActorTokenTyp is the JOSE typ of the actor token that proves the agent's key.
	ActorTokenTyp = "kelso-actor+jwt" //nolint:gosec // G101: a JOSE typ, not a credential
)

// actorTokenTTL is the actor token's lifetime; the gateway refuses more than 60 s.
const actorTokenTTL = 30

// AgentExchange asks for a token family for an agent, narrowed from this client's own (05 Act chains).
type AgentExchange struct {
	Agent    string    // the agt_ id the gateway registered for AgentKey's thumbprint
	AgentKey *dpop.Key // the agent's DPoP key; the new tokens are bound to it
	Resource string    // ResourceAPI or ResourceMCP
	// Scope, when set, is the space-separated scopes, a subset of the subject's. Agents never get admin:* or
	// approvals:decide.
	Scope string
	// Constraints, when set, is the kelso_constraints JSON: {"connections":[…],"may":{…},"ops":[…],"ttl":"1h","ip_allow":[…]}.
	// It can only narrow.
	Constraints json.RawMessage
	Session     string // "" inherits the subject's work session, "new" starts one (not for an app), or a ws_ id to join
	Taint       string // the starting taint of the session: "", "none", "base" or "high"
}

// ExchangeForAgent exchanges this client's access token (the subject) for a token family for an agent. The DPoP
// proof is signed with this client's key with ath over the subject token, so only the holder of the subject token's
// key can exchange it; the actor token is signed with the agent's key, audience the token endpoint. The returned
// Tokens are bound to the agent's key: use them with a Client whose Key is AgentKey (with Access keyed by Resource).
func (c *Client) ExchangeForAgent(ctx context.Context, x AgentExchange) (*Tokens, error) {
	if x.AgentKey == nil || x.Agent == "" {
		return nil, errors.New("kelso: an exchange needs the agent and its key")
	}
	if x.Resource != ResourceAPI && x.Resource != ResourceMCP {
		return nil, errors.New("kelso: an exchange needs the resource " + ResourceAPI + " or " + ResourceMCP)
	}
	subject, err := c.accessToken(ctx, ResourceAPI, false)
	if err != nil {
		return nil, err
	}
	actor, err := c.actorToken(x.AgentKey, x.Agent)
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type":         {GrantTokenExchange},
		"subject_token":      {subject.Token},
		"subject_token_type": {TokenTypeAccessToken},
		"actor_token":        {actor},
		"actor_token_type":   {TokenTypeJWT},
		"resource":           {c.ResourceURI(x.Resource)},
		"client_id":          {c.clientID},
	}
	if s := strings.TrimSpace(x.Scope); s != "" {
		form.Set("scope", s)
	}
	if len(x.Constraints) > 0 {
		if !json.Valid(x.Constraints) {
			return nil, errors.New("kelso: constraints are not JSON")
		}
		form.Set("kelso_constraints", string(x.Constraints))
	}
	if x.Session != "" {
		form.Set("kelso_session", x.Session)
	}
	if x.Taint != "" {
		form.Set("kelso_session_taint", x.Taint)
	}
	proofKey := c.key
	if !strings.EqualFold(subject.Type, "DPoP") {
		proofKey = x.AgentKey // an unbound subject has no key to prove
	}
	tr, err := c.tokenRequestProved(ctx, form, proofKey, subject.Token)
	if err != nil {
		return nil, err
	}
	t := &Tokens{Refresh: tr.Refresh, Access: map[string]AccessToken{x.Resource: tr.Access}, Session: tr.Session}
	return t, nil
}

// actorToken is the RFC 8693 actor token: a short-lived JWT signed with the agent's key, naming the agent, with the
// token endpoint as audience and the key's thumbprint as cnf.jkt.
func (c *Client) actorToken(key *dpop.Key, agent string) (string, error) {
	var jti [16]byte
	_, _ = rand.Read(jti[:]) // crypto/rand.Read never fails (Go 1.24+)
	iat := c.now().Unix()
	return key.SignJWT(ActorTokenTyp, map[string]any{
		"sub": agent,
		"aud": c.endpoint("/oauth2/token"),
		"iat": iat,
		"exp": iat + actorTokenTTL,
		"jti": base64.RawURLEncoding.EncodeToString(jti[:]),
		"cnf": map[string]string{"jkt": key.Thumbprint()},
	})
}
