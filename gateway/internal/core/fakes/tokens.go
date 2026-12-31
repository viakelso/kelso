package fakes

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// Compile-time checks for the token service's REST-facing ports (core/ports_tokens.go).
var (
	_ core.AuthorizationServer = (*AuthorizationServer)(nil)
	_ core.TokenAdmin          = (*TokenAdmin)(nil)
)

// AuthorizationServer is an in-memory authorization server for handler tests. It issues opaque access tokens and
// registers them in Tokens (a *TokenService), so requests authenticated with them work end to end. Device codes are
// approved with Approve or DecideDeviceAuthorization; no DPoP or PKCE checks are made beyond presence.
type AuthorizationServer struct {
	mu     sync.Mutex
	Issuer string
	Tokens *TokenService
	Clock  core.Clock
	// Connections are shown on every consent (registered app clients); Decided is the last decision's connections and
	// DecidedTTL its admin session length (kelso_ttl).
	Connections []core.ConsentConnection
	Decided     []core.ConnectionID
	// Rules are returned with Connections; DecidedRules is the last decision's.
	Rules, DecidedRules []string
	DecidedTTL          time.Duration
	devices             map[string]*fakeDevice // by device code
	codes               map[string]core.AuthorizeRequest
}

type fakeDevice struct {
	da   core.DeviceAuthorization
	code string
	user core.UserID
}

func (a *AuthorizationServer) now() time.Time {
	if a.Clock != nil {
		return a.Clock.Now()
	}
	return time.Now()
}

// Metadata implements core.AuthorizationServer.
func (a *AuthorizationServer) Metadata(context.Context, core.WorkspaceID) (map[string]any, error) {
	return map[string]any{"issuer": a.Issuer, "token_endpoint": a.Issuer + "/oauth2/token"}, nil
}

// ProtectedResourceMetadata implements core.AuthorizationServer.
func (a *AuthorizationServer) ProtectedResourceMetadata(_ context.Context, _ core.WorkspaceID, r string) (map[string]any, error) {
	if r != "v1" && r != "mcp" {
		return nil, kelso.New(problem.NotFound, "resource")
	}
	return map[string]any{"resource": a.Issuer + "/" + r, "authorization_servers": []string{a.Issuer}}, nil
}

// JWKS implements core.AuthorizationServer (an empty set).
func (a *AuthorizationServer) JWKS(context.Context, core.WorkspaceID) (json.RawMessage, error) {
	return json.RawMessage(`{"keys":[]}`), nil
}

// DPoPNonce implements core.AuthorizationServer.
func (a *AuthorizationServer) DPoPNonce(context.Context, core.WorkspaceID) (string, error) {
	return "fake-nonce", nil
}

// DeviceAuthorization implements core.AuthorizationServer.
func (a *AuthorizationServer) DeviceAuthorization(_ context.Context, _ core.WorkspaceID, req core.DeviceAuthorizationRequest) (core.DeviceAuthorizationGrant, error) {
	if req.ClientID == "" {
		return core.DeviceAuthorizationGrant{}, &core.OAuthError{Code: "invalid_client", Status: 401}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices == nil {
		a.devices = map[string]*fakeDevice{}
	}
	code := ids.New("dc_")
	user := "BCDF-" + code[len(code)-4:]
	a.devices[code] = &fakeDevice{code: code, da: core.DeviceAuthorization{
		UserCode: user, ClientID: req.ClientID, ClientName: req.ClientID, Scopes: []string{core.ScopeOpsRead}, Status: "pending",
		CreatedAt: a.now(), ExpiresAt: a.now().Add(10 * time.Minute),
	}}
	return core.DeviceAuthorizationGrant{DeviceCode: code, UserCode: user, VerificationURI: a.Issuer + "/device", ExpiresIn: 600, Interval: 5}, nil
}

func (a *AuthorizationServer) byUserCode(code string) *fakeDevice {
	for _, d := range a.devices {
		if d.da.UserCode == code {
			return d
		}
	}
	return nil
}

// Token implements core.AuthorizationServer for the device_code grant (other grants: unsupported_grant_type).
func (a *AuthorizationServer) Token(_ context.Context, wsp core.WorkspaceID, req core.TokenRequest) (core.TokenResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if req.GrantType != "urn:ietf:params:oauth:grant-type:device_code" {
		return core.TokenResult{}, &core.OAuthError{Code: "unsupported_grant_type", Status: 400}
	}
	d, ok := a.devices[req.DeviceCode]
	if !ok || d.da.Status == "consumed" {
		return core.TokenResult{}, &core.OAuthError{Code: "expired_token", Status: 400}
	}
	switch d.da.Status {
	case "pending":
		return core.TokenResult{}, &core.OAuthError{Code: "authorization_pending", Status: 400}
	case "denied":
		return core.TokenResult{}, &core.OAuthError{Code: "access_denied", Status: 400}
	}
	d.da.Status = "consumed"
	tok := ids.New("at_")
	dev := core.PrincipalID(ids.New(ids.PrefixDevice))
	if a.Tokens != nil {
		a.Tokens.Issue(tok, core.Principal{
			Workspace: wsp, ID: dev, Kind: ids.KindDevice, Level: core.LevelStandard, Scopes: d.da.Scopes,
			Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(d.user), dev}}, Family: core.FamilyID(ids.New(ids.PrefixFamily)),
		})
	}
	return core.TokenResult{AccessToken: tok, TokenType: "DPoP", ExpiresIn: 600}, nil
}

// Authorize implements core.AuthorizationServer: a signed-in user is sent to the consent page, anyone else sign_in.
func (a *AuthorizationServer) Authorize(_ context.Context, _ core.WorkspaceID, p *core.Principal, _ core.AuthorizeRequest) (core.AuthorizeResult, error) {
	if p == nil {
		return core.AuthorizeResult{Interaction: core.InteractionSignIn}, nil
	}
	return core.AuthorizeResult{Interaction: core.InteractionConsent}, nil
}

// DescribeAuthorization implements core.AuthorizationServer: the request as asked.
func (a *AuthorizationServer) DescribeAuthorization(_ context.Context, _ core.Principal, req core.AuthorizeRequest) (core.AuthorizationConsent, error) {
	lvl := req.Level
	if lvl == "" {
		lvl = core.LevelStandard
	}
	out := core.AuthorizationConsent{ClientID: req.ClientID, ClientName: req.ClientID, RedirectURI: req.RedirectURI,
		Resource: req.Resource, Level: lvl, Scopes: strings.Fields(req.Scope), Connections: a.Connections,
		Rules: a.Rules}
	if lvl == core.LevelTop {
		out.TopSession = &core.TopSession{Default: 15 * time.Minute, Max: 8 * time.Hour, Requested: req.TTL}
	}
	return out, nil
}

// StartRemoteSignIn implements core.AuthorizationServer: a ticket naming the challenge.
func (a *AuthorizationServer) StartRemoteSignIn(_ context.Context, _ core.Principal, challenge, _ string) (core.RemoteSignInTicket, error) {
	return core.RemoteSignInTicket{Ticket: "ticket." + challenge, Check: "ABC-DEF"}, nil
}

// DecideAuthorization implements core.AuthorizationServer: allow redirects with a code, deny with access_denied.
func (a *AuthorizationServer) DecideAuthorization(_ context.Context, _ core.Principal, req core.AuthorizeRequest, d core.AuthorizationDecision) (core.AuthorizeResult, error) {
	a.mu.Lock()
	a.Decided, a.DecidedTTL, a.DecidedRules = d.Connections, req.TTL, d.Rules
	a.mu.Unlock()
	if !d.Allow {
		return core.AuthorizeResult{RedirectURI: req.RedirectURI + "?error=access_denied&state=" + req.State + "&iss=" + a.Issuer}, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.codes == nil {
		a.codes = map[string]core.AuthorizeRequest{}
	}
	code := ids.New("code_")
	a.codes[code] = req
	return core.AuthorizeResult{RedirectURI: req.RedirectURI + "?code=" + code + "&state=" + req.State + "&iss=" + a.Issuer}, nil
}

// Revoke implements core.AuthorizationServer: an issued token's family is revoked.
func (a *AuthorizationServer) Revoke(ctx context.Context, wsp core.WorkspaceID, token, _ string) error {
	if a.Tokens == nil {
		return nil
	}
	a.Tokens.mu.Lock()
	p, ok := a.Tokens.Tokens[token]
	a.Tokens.mu.Unlock()
	if ok {
		return a.Tokens.RevokeFamily(ctx, wsp, p.Family, "revoked")
	}
	return nil
}

// GetDeviceAuthorization implements core.AuthorizationServer.
func (a *AuthorizationServer) GetDeviceAuthorization(_ context.Context, _ core.Principal, userCode string) (core.DeviceAuthorization, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	d := a.byUserCode(userCode)
	if d == nil || d.da.Status != "pending" {
		return core.DeviceAuthorization{}, kelso.New(problem.NotFound, "device authorization")
	}
	return d.da, nil
}

// DecideDeviceAuthorization implements core.AuthorizationServer; approve needs a non-nil StepUp.
func (a *AuthorizationServer) DecideDeviceAuthorization(_ context.Context, p core.Principal, userCode string, dec core.DeviceDecision) (core.DeviceAuthorization, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	d := a.byUserCode(userCode)
	if d == nil {
		return core.DeviceAuthorization{}, kelso.New(problem.NotFound, "device authorization")
	}
	if d.da.Status != "pending" {
		return core.DeviceAuthorization{}, kelso.New(problem.ApprovalClosed, d.da.Status)
	}
	switch dec.Verdict {
	case "approve":
		if dec.StepUp == nil {
			return core.DeviceAuthorization{}, kelso.New(problem.StepUpRequired, "")
		}
		d.da.Status, d.user = "approved", core.UserID(p.ID)
	case "deny":
		d.da.Status = "denied"
	default:
		return core.DeviceAuthorization{}, kelso.New(problem.InvalidInput, "verdict")
	}
	return d.da, nil
}

// TokenAdmin keeps agents and work sessions in memory; families come from a *TokenService's issued tokens.
type TokenAdmin struct {
	mu       sync.Mutex
	Tokens   *TokenService
	Clock    core.Clock
	agents   map[core.AgentID]core.AgentRecord
	sessions map[core.SessionID]core.WorkSession
}

func (t *TokenAdmin) now() time.Time {
	if t.Clock != nil {
		return t.Clock.Now()
	}
	return time.Now()
}

// ListFamilies implements core.TokenAdmin: families of issued tokens rooted at p's root.
func (t *TokenAdmin) ListFamilies(_ context.Context, p core.Principal, _ core.TokenPage) ([]core.TokenFamily, string, error) {
	var out []core.TokenFamily
	if t.Tokens == nil {
		return out, "", nil
	}
	t.Tokens.mu.Lock()
	defer t.Tokens.mu.Unlock()
	seen := map[core.FamilyID]bool{}
	for _, q := range t.Tokens.Tokens {
		if q.Family == "" || seen[q.Family] || q.Root() != p.Root() {
			continue
		}
		seen[q.Family] = true
		reach := core.ReachAll
		if len(q.Constraints.Connections) > 0 {
			reach = core.ReachFixed
		}
		out = append(out, core.TokenFamily{ID: q.Family, Principal: q.ID, Level: q.Level, Scopes: q.Scopes, Constraints: q.Constraints, Reach: reach,
			Session: q.Session, DPoP: q.DPoP})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, "", nil
}

// RevokeFamilyAs implements core.TokenAdmin.
func (t *TokenAdmin) RevokeFamilyAs(ctx context.Context, p core.Principal, fam core.FamilyID) error {
	if t.Tokens == nil {
		return kelso.New(problem.NotFound, "family")
	}
	return t.Tokens.RevokeFamily(ctx, p.Workspace, fam, "revoked")
}

// ListAgents implements core.TokenAdmin.
func (t *TokenAdmin) ListAgents(_ context.Context, p core.Principal, _ core.TokenPage) ([]core.AgentRecord, string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []core.AgentRecord
	for _, a := range t.agents {
		if a.Parent == p.ID {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, "", nil
}

// CreateAgent implements core.TokenAdmin.
func (t *TokenAdmin) CreateAgent(_ context.Context, p core.Principal, name, jkt string, _ ...string) (core.AgentRecord, error) {
	if name == "" || len(jkt) != 43 {
		return core.AgentRecord{}, kelso.New(problem.InvalidInput, "name or jkt")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.agents == nil {
		t.agents = map[core.AgentID]core.AgentRecord{}
	}
	for _, a := range t.agents {
		if a.Parent == p.ID && a.Name == name {
			return core.AgentRecord{}, kelso.New(problem.Conflict, "agent name")
		}
	}
	a := core.AgentRecord{ID: core.AgentID(ids.New(ids.PrefixAgent)), Name: name, Parent: p.ID, JKT: jkt, CreatedAt: t.now()}
	t.agents[a.ID] = a
	return a, nil
}

// DeleteAgent implements core.TokenAdmin.
func (t *TokenAdmin) DeleteAgent(_ context.Context, p core.Principal, id core.AgentID) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	a, ok := t.agents[id]
	if !ok || a.Parent != p.ID {
		return kelso.New(problem.NotFound, "agent")
	}
	delete(t.agents, id)
	return nil
}

// CreateSession implements core.TokenAdmin: agents get session_inherit_required.
func (t *TokenAdmin) CreateSession(_ context.Context, p core.Principal, req core.SessionRequest) (core.WorkSession, error) {
	if p.Kind == ids.KindAgent {
		return core.WorkSession{}, kelso.New(problem.SessionInheritRequired, "")
	}
	if p.App != "" {
		return core.WorkSession{}, kelso.New(problem.InsufficientScope, "sessions:create")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sessions == nil {
		t.sessions = map[core.SessionID]core.WorkSession{}
	}
	taint := req.Taint
	if taint == "" {
		taint = core.TaintNone
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = 7 * 24 * time.Hour
	}
	ws := core.WorkSession{ID: core.SessionID(ids.New(ids.PrefixSession)), Taint: taint, ConfMax: "public", CreatedAt: t.now(), ExpiresAt: t.now().Add(ttl)}
	t.sessions[ws.ID] = ws
	return ws, nil
}

// GetSession implements core.TokenAdmin.
func (t *TokenAdmin) GetSession(_ context.Context, _ core.Principal, id core.SessionID) (core.WorkSession, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ws, ok := t.sessions[id]
	if !ok {
		return core.WorkSession{}, kelso.New(problem.NotFound, "session")
	}
	return ws, nil
}

// CloseSession implements core.TokenAdmin.
func (t *TokenAdmin) CloseSession(_ context.Context, _ core.Principal, id core.SessionID) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	ws, ok := t.sessions[id]
	if !ok {
		return kelso.New(problem.NotFound, "session")
	}
	now := t.now()
	ws.ClosedAt = &now
	t.sessions[id] = ws
	return nil
}
