package upstream

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/keywrap"
)

// BeginRequest is Begin with what the HTTP layer knows besides the port's fields.
type BeginRequest struct {
	core.UpstreamBegin
	// User and Session are the signed-in user and web session that begin a link or a confirmation.
	User    core.UserID
	Session string
	// EnrolCode is the enrol code a first-run or recovery link spends (authn consumed it and names its user).
	EnrolCode string
	// DPoPJKT is the DPoP key of the page that begins a sign-in: the web session the callback starts is bound to it.
	DPoPJKT string
	// ReturnTo is a path on the gateway's web origin the callback redirects to.
	ReturnTo string
}

// Result is a callback the relying party accepted: the verified claims and the request it completes.
type Result struct {
	core.UpstreamClaims
	User      core.UserID // the user that began a link or a confirmation (or the enrol code's)
	Session   string
	EnrolCode string
	DPoPJKT   string
	ReturnTo  string
	// RequestCreatedAt is when the round trip began (auth_time is checked against it).
	RequestCreatedAt time.Time
	// ExpiresAt is the ID token's exp.
	ExpiresAt time.Time
	// ClientID is the provider's client the token was issued to (upstream evidence is verified against it).
	ClientID string
	refresh  *sealed // the provider's refresh token, sealed for the link
	key      key     // the provider key that signed the ID token
	jwksURI  string
}

// Key is the provider key that signed the accepted ID token (zero for a refusal).
func (r Result) Key() evidence.UpstreamKey { return r.key.UpstreamKey }

// KeyJWK is that key's JWK as the provider published it (evidence.ParseUpstreamKey parses it back), for a floor
// approval's upstream half, which the passkey half records later.
func (r Result) KeyJWK() json.RawMessage { return r.key.raw }

// LinkBound is the bound value of a link confirmation (purpose link of the Confirmer, reference the provider): the
// workspace, the provider and the user who links, so the derived nonce binds the round trip to exactly that link.
func LinkBound(wsp core.WorkspaceID, idp core.IdentityProviderID, user core.UserID) []byte {
	h := sha256.New()
	h.Write([]byte("kelso-upstream-link-v1"))
	for _, s := range []string{string(wsp), string(idp), string(user)} {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(s)))) // #nosec G115 -- ids are short
		h.Write([]byte(s))
	}
	return h.Sum(nil)
}

// NewBinder returns a fresh binder cookie value.
func NewBinder() string { return b64e(random(32)) }

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func hash(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func pkceAAD(wsp core.WorkspaceID, stateHash []byte) []byte {
	return aead.Frame(string(keywrap.PurposeData), string(wsp), "upstream_requests", b64e(stateHash), "pkce", "1")
}

func refreshAAD(wsp core.WorkspaceID, link string) []byte {
	return aead.Frame(string(keywrap.PurposeData), string(wsp), "oidc_links", link, "idp_refresh_token", "1")
}

func idTokenAAD(wsp core.WorkspaceID, session string) []byte {
	return aead.Frame(string(keywrap.PurposeData), string(wsp), "upstream_sessions", session, "id_token", "1")
}

// Begin implements core.UpstreamIdentity for a sign-in (link and confirm need the signed-in user: BeginFor).
func (s *Service) Begin(ctx context.Context, b core.UpstreamBegin) (core.UpstreamRedirect, error) {
	return s.BeginFor(ctx, BeginRequest{UpstreamBegin: b})
}

// BeginFor starts a round trip at the workspace's provider and returns the authorization URL. A sign-in needs
// nothing more; a link needs a link confirmation challenge of the signed-in user (its nonce is derived from it and
// LinkBound) or an enrol code; a confirmation needs an unspent upstream challenge of the signed-in user and session
// (its nonce is derived from the challenge's purpose and bound value). The request is stored with the state's hash,
// the binder's hash, the sealed PKCE verifier and the nonce, for RequestTTL (and never past the challenge).
func (s *Service) BeginFor(ctx context.Context, b BeginRequest) (core.UpstreamRedirect, error) {
	if b.Workspace != "" && b.Workspace != s.cfg.Workspace {
		return core.UpstreamRedirect{}, kelso.New(problem.WorkspaceMismatch, "")
	}
	p, err := s.only(ctx, b.IdP)
	if err != nil {
		return core.UpstreamRedirect{}, err
	}
	if err := secretSet(p); err != nil {
		return core.UpstreamRedirect{}, err
	}
	doc, err := s.discovery(ctx, p)
	if err != nil {
		return core.UpstreamRedirect{}, err
	}
	now := s.now()
	exp := now.Add(RequestTTL)
	row := store.UpstreamRequestInsertParams{WorkspaceID: s.wsp(), IdpID: string(p.ID), Purpose: string(b.Purpose),
		ReturnTo: b.ReturnTo, Now: now}
	promptLogin := p.Settings.SigninPromptLogin
	switch b.Purpose {
	case core.UpstreamSignIn:
		if b.Challenge != "" || b.User != "" || b.EnrolCode != "" {
			return core.UpstreamRedirect{}, kelso.New(problem.InvalidInput, "a sign-in names no challenge")
		}
		row.Nonce = b64e(random(32))
		if b.DPoPJKT != "" {
			row.DpopJkt = &b.DPoPJKT
		}
	case core.UpstreamLink:
		promptLogin = true
		switch {
		case b.EnrolCode != "" && b.User != "" && b.Challenge == "":
			row.Nonce = b64e(random(32))
			row.EnrolCodeID = &b.EnrolCode
			user := string(b.User)
			row.UserID = &user
			if b.DPoPJKT != "" {
				row.DpopJkt = &b.DPoPJKT
			}
		case b.Challenge != "" && b.EnrolCode == "":
			// The Confirmer names its challenges (the database's, or core/fakes' in tests): only the prefix and a bound
			// on the length are checked here; Spend checks the rest at the callback.
			if !strings.HasPrefix(string(b.Challenge), string(ids.PrefixConfirmChallenge)) || !printable(string(b.Challenge), 1, 64) {
				return core.UpstreamRedirect{}, kelso.New(problem.InvalidInput, "challenge_id")
			}
			cid := string(b.Challenge)
			row.ChallengeID = &cid
			if b.User != "" {
				user := string(b.User)
				row.UserID = &user
				row.Nonce = evidence.UpstreamNonce(string(core.ConfirmLink), string(b.Challenge), LinkBound(s.cfg.Workspace, p.ID, b.User))
			} else {
				// A link another package completes for someone not signed in yet (an invite): the challenge's own owner
				// binds it at the callback, which starts a web session bound to the page's DPoP key.
				row.Nonce = evidence.UpstreamNonce(string(core.ConfirmLink), string(b.Challenge), nil)
				if b.DPoPJKT != "" {
					row.DpopJkt = &b.DPoPJKT
				}
			}
			if b.Session != "" {
				row.SessionID = &b.Session
			}
		default:
			return core.UpstreamRedirect{}, kelso.New(problem.InvalidInput, "a link needs a link confirmation or an enrol code")
		}
	case core.UpstreamConfirm:
		promptLogin = true
		ch, err := s.confirmChallenge(ctx, b, now)
		if err != nil {
			return core.UpstreamRedirect{}, err
		}
		cid := ch.ID
		row.ChallengeID = &cid
		row.UserID = ch.UserID
		row.SessionID = ch.SessionID
		row.Nonce = evidence.UpstreamNonce(ch.Purpose, ch.ID, ch.BoundHash)
		if ch.ExpiresAt.Before(exp) {
			exp = ch.ExpiresAt
		}
	default:
		return core.UpstreamRedirect{}, kelso.New(problem.InvalidInput, "purpose must be sign_in, link or confirm")
	}
	binder := b.Binder
	set := ""
	if raw, err := b64(binder); err != nil || len(raw) != 32 {
		// Absent or not one this gateway set: a fresh one.
		binder = NewBinder()
		set = binder
	}
	state := string(p.ID) + "." + b64e(random(32))
	verifier := b64e(random(32))
	row.StateHash, row.BinderHash, row.ExpiresAt = hash(state), hash(binder), exp
	sl, err := s.seal(ctx, pkceAAD(s.cfg.Workspace, row.StateHash), []byte(verifier))
	if err != nil {
		return core.UpstreamRedirect{}, err
	}
	row.PkceEnc, row.PkceWdek, row.PkceKref = sl.enc, sl.w.DEK, sl.w.KeyRef
	err = s.tx(ctx, func(q *store.Queries) error {
		if err := q.UpstreamRequestInsert(ctx, row); err != nil {
			return internal("insert request", err)
		}
		_, err := q.UpstreamRequestSweep(ctx, s.wsp(), now.Add(-RequestTTL))
		return err
	})
	if err != nil {
		return core.UpstreamRedirect{}, internal("begin", err)
	}
	v := url.Values{
		"response_type":         {"code"},
		"response_mode":         {"query"},
		"client_id":             {p.ClientID},
		"redirect_uri":          {s.RedirectURI()},
		"scope":                 {s.scope(p, b.Purpose)},
		"state":                 {state},
		"nonce":                 {row.Nonce},
		"code_challenge":        {b64e(hash(verifier))},
		"code_challenge_method": {"S256"},
	}
	if promptLogin {
		v.Set("prompt", "login")
	}
	if b.Purpose == core.UpstreamConfirm {
		v.Set("max_age", "0") // fixed for confirmations (ADR-0027 §2.3)
	}
	if len(p.Settings.ACRValues) > 0 {
		v.Set("acr_values", strings.Join(p.Settings.ACRValues, " "))
	}
	u, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return core.UpstreamRedirect{}, s.unavailable("authorization endpoint", err)
	}
	q := u.Query()
	for k, vs := range v {
		q[k] = vs
	}
	u.RawQuery = q.Encode()
	return core.UpstreamRedirect{URL: u.String(), SetBinder: set, ExpiresAt: exp}, nil
}

// scope is openid, plus offline_access for a sign-in or link when the admin enabled refresh-based rechecks
// (ADR-0026 §6; a confirmation needs no refresh token, ADR-0027 §2.3), plus the admin's extra scopes for every
// purpose (a scope that picks the provider's organisation must hold for confirmations too).
func (s *Service) scope(p Provider, purpose core.UpstreamPurpose) string {
	sc := []string{"openid"}
	if p.Settings.OfflineAccess && purpose != core.UpstreamConfirm {
		sc = append(sc, "offline_access")
	}
	return strings.Join(append(sc, p.Settings.ExtraScopes...), " ")
}

// confirmChallenge reads the confirmation challenge an upstream confirmation completes: unspent, undenied,
// unexpired, created in the upstream method, of the signed-in user and (when it names one) session.
func (s *Service) confirmChallenge(ctx context.Context, b BeginRequest, now time.Time) (store.ConfirmChallenge, error) {
	refused := kelso.New(problem.NotFound, "challenge")
	if ids.Check(ids.PrefixConfirmChallenge, string(b.Challenge)) != nil || b.User == "" {
		return store.ConfirmChallenge{}, refused
	}
	var ch store.ConfirmChallenge
	err := s.tx(ctx, func(q *store.Queries) error {
		var err error
		ch, err = q.ConfirmGet(ctx, s.wsp(), string(b.Challenge))
		if store.IsNotFound(err) {
			return refused
		}
		return err
	})
	if err != nil {
		return store.ConfirmChallenge{}, internal("get challenge", err)
	}
	switch {
	case ch.UsedAt != nil || ch.DeniedAt != nil || !now.Before(ch.ExpiresAt) || ch.UserID == nil ||
		*ch.UserID != string(b.User) || (ch.SessionID != nil && *ch.SessionID != b.Session && !cliHandOff(ch)):
		return store.ConfirmChallenge{}, refused
	case ch.Method != string(core.ConfirmUpstream):
		return store.ConfirmChallenge{}, kelso.New(problem.ConfirmationMethodMismatch, "")
	case ch.Purpose == string(core.ConfirmLink):
		return store.ConfirmChallenge{}, kelso.New(problem.InvalidInput, "a link challenge begins with purpose link")
	}
	return ch, nil
}

// cliHandOff reports a step-up bound to a CLI token family rather than a web session: the CLI hands its step-up off
// to the same user's browser, whose session begins the round trip (ADR-0027 §2.6). Only a step-up is handed off; the
// repeated request that spends it is the CLI's own, checked against the family.
func cliHandOff(ch store.ConfirmChallenge) bool {
	return ch.Purpose == string(core.ConfirmStepUp) && ch.SessionID != nil &&
		ids.Check(ids.PrefixFamily, *ch.SessionID) == nil
}

// Complete implements core.UpstreamIdentity.
func (s *Service) Complete(ctx context.Context, query map[string]string, binder string) (core.UpstreamClaims, error) {
	r, err := s.CompleteRequest(ctx, query, binder)
	return r.UpstreamClaims, err
}

// StateBegun reports whether state is one BeginFor handed out that still waits for its callback. It spends nothing.
func (s *Service) StateBegun(ctx context.Context, state string) bool {
	if state == "" || len(state) > maxStateLen {
		return false
	}
	begun := false
	err := s.tx(ctx, func(q *store.Queries) (err error) {
		begun, err = q.UpstreamRequestBegun(ctx, s.wsp(), hash(state), s.now())
		return err
	})
	return err == nil && begun
}

// maxStateLen is the longest state a callback is looked up by; BeginFor's are shorter.
const maxStateLen = 512

// CompleteRequest accepts a callback (its query parameters as received) or refuses it with upstream_auth_failed
// (upstream_unavailable when the provider didn't answer). The state is spent first, in its own transaction, so a
// state is used once whatever happens next; then the binder, the iss parameter, the code exchange and the ID token
// are checked, outside any transaction. The provider key that signed the token is recorded, and logged the first
// time (upstream.key_seen), before the claims are returned.
func (s *Service) CompleteRequest(ctx context.Context, query map[string]string, binder string) (Result, error) {
	state := query["state"]
	if state == "" || len(state) > maxStateLen {
		return Result{}, s.refused("no state")
	}
	now := s.now()
	var req store.UpstreamRequest
	err := s.tx(ctx, func(q *store.Queries) error {
		var err error
		req, err = q.UpstreamRequestSpend(ctx, now, s.wsp(), hash(state))
		return err
	})
	if store.IsNotFound(err) {
		return Result{}, s.refused("unknown, reused or expired state")
	}
	if err != nil {
		return Result{}, internal("spend request", err)
	}
	// After the spend a refusal still names the round trip it ends (its purpose, challenge and user, never claims), so
	// the package that completes a confirmation can log why (confirm.failed).
	part := requestResult(req)
	if binder == "" || subtle.ConstantTimeCompare(hash(binder), req.BinderHash) != 1 {
		return part, s.refused("binder")
	}
	if !strings.HasPrefix(state, req.IdpID+".") {
		return part, s.refused("state names another provider")
	}
	if e := query["error"]; e != "" {
		return part, s.refused("provider error " + limit(e, 64))
	}
	p, err := s.provider(ctx, core.IdentityProviderID(req.IdpID))
	if err != nil {
		return part, s.refused("provider gone")
	}
	doc, err := s.discovery(ctx, p)
	if err != nil {
		return part, err
	}
	// RFC 9207: when the provider advertises the iss parameter it must be there and name the issuer; when it is
	// present anyway it must name the issuer too (a mix-up attempt names another).
	if iss, ok := query["iss"]; (doc.IssParameter && !ok) || (ok && iss != p.Issuer) {
		return part, s.refused("iss parameter")
	}
	code := query["code"]
	if code == "" {
		return part, s.refused("no code")
	}
	verifier, err := s.open(ctx, pkceAAD(s.cfg.Workspace, req.StateHash),
		sealed{enc: req.PkceEnc, w: keys.Wrapped{DEK: req.PkceWdek, KeyRef: req.PkceKref}})
	if err != nil {
		return part, err
	}
	tok, err := s.tokenRequest(ctx, p, doc, url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {s.RedirectURI()}, "code_verifier": {string(verifier)}})
	var gr grantRefused
	if errors.As(err, &gr) {
		// An expired or replayed code (the back button), or a user the provider no longer signs in: the sign-in's
		// refusal, not an internal error.
		return part, s.refused(gr.code)
	}
	if err != nil {
		return part, err
	}
	fresh := req.Purpose != string(core.UpstreamSignIn) || p.Settings.SigninPromptLogin
	confirm := req.Purpose == string(core.UpstreamConfirm)
	cl, k, err := s.verifyIDToken(ctx, p, doc, tok.IDToken, req.Nonce, req.CreatedAt, fresh, confirm)
	if err != nil {
		return part, err
	}
	res := part
	res.IdP, res.Issuer, res.Subject, res.ACR, res.AMR = p.ID, cl.Iss, cl.Sub, cl.ACR, cl.AMR
	res.Email, res.Name, res.IDToken, res.AuthTime = cl.Email, cl.Name, tok.IDToken, cl.AuthTime
	res.ExpiresAt, res.ClientID, res.key, res.jwksURI = cl.Exp, p.ClientID, k, doc.JWKSURI
	if tok.RefreshToken != "" {
		res.refresh = &sealed{enc: []byte(tok.RefreshToken)} // sealed per link when the link is known (SealRefresh)
	}
	if err := s.tx(ctx, func(q *store.Queries) error { return s.KeySeen(ctx, q, res) }); err != nil {
		return Result{}, err
	}
	return res, nil
}

// requestResult is what a spent round trip names: its purpose, provider, challenge, user, session, enrol code, DPoP
// key, return path and start, with no claims yet.
func requestResult(req store.UpstreamRequest) Result {
	r := Result{UpstreamClaims: core.UpstreamClaims{IdP: core.IdentityProviderID(req.IdpID),
		Purpose: core.UpstreamPurpose(req.Purpose)}, ReturnTo: req.ReturnTo, RequestCreatedAt: req.CreatedAt}
	if req.ChallengeID != nil {
		r.Challenge = core.ConfirmChallengeID(*req.ChallengeID)
	}
	if req.UserID != nil {
		r.User = core.UserID(*req.UserID)
	}
	if req.SessionID != nil {
		r.Session = *req.SessionID
	}
	if req.EnrolCodeID != nil {
		r.EnrolCode = *req.EnrolCodeID
	}
	if req.DpopJkt != nil {
		r.DPoPJKT = *req.DpopJkt
	}
	return r
}

func limit(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// KeySeen records, in q's transaction, the provider key that signed res's ID token; the first acceptance under a
// key and kid appends upstream.key_seen (idp, iss, kid, the JWK as published, its RFC 7638 thumbprint, jwks_uri), which
// offline verification of upstream evidence reads (ADR-0027 §5).
func (s *Service) KeySeen(ctx context.Context, q *store.Queries, res Result) error {
	if res.key.raw == nil {
		return nil
	}
	tp, err := base64.RawURLEncoding.DecodeString(res.key.Thumbprint())
	if err != nil {
		return internal("key thumbprint", err)
	}
	first, err := q.UpstreamKeySeen(ctx, store.UpstreamKeySeenParams{WorkspaceID: s.wsp(), IdpID: string(res.IdP),
		Thumbprint: tp, Kid: res.key.Kid, Jwk: res.key.raw, JwksUri: res.jwksURI, Now: s.now()})
	if err != nil {
		return internal("record key", err)
	}
	if !first {
		return nil
	}
	return s.audit(ctx, q, core.AuditAuth, audit.EventUpstreamKeySeen, map[string]any{"idp": string(res.IdP),
		"iss": res.Issuer, "kid": res.key.Kid, "jwk": res.key.raw, "thumbprint": res.key.Thumbprint(),
		"jwks_uri": res.jwksURI})
}

// tokenResponse is the token endpoint's answer (RFC 6749 §5.1, OpenID Connect Core 1.0 §3.1.3.3).
type tokenResponse struct {
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	Error        string `json:"error"`
}

// grantRefused is the token endpoint's definitive refusal of a grant: an OAuth error answer (RFC 6749 §5.2) with a
// 4xx status, other than the ones that are about kelso's own client (configurationErrors) or ask to come back later
// (retryErrors). RFC 6749 defines no "retry later" for a 400, and providers name a user they no longer sign in
// differently (invalid_grant, or invalid_request for a deactivated user, among others). At the callback the sign-in
// is refused; at a recheck the link needs a fresh upstream sign-in. code is the provider's error code, cleaned.
type grantRefused struct{ code string }

func (g grantRefused) Error() string {
	return "upstream: the token endpoint refused the grant: " + g.code
}

// configurationErrors are the token endpoint's answers about kelso's client rather than the grant: the admin fixes
// them at the provider, and a user's link is not to blame (RFC 6749 §5.2).
var configurationErrors = []string{"invalid_client", "unauthorized_client"}

// retryErrors ask the client to come back later (RFC 6749 §4.1.2.1, RFC 8628 §3.5): the provider is unavailable.
var retryErrors = []string{"temporarily_unavailable", "slow_down"}

// errorCode is a provider's error code as kelso logs and audits it: the RFC 6749 §5.2 characters only (printable
// ASCII without '"' and '\'), at most 64 of them; anything else is "invalid_error_code".
func errorCode(c string) string {
	if c == "" || len(c) > 64 {
		return "invalid_error_code"
	}
	for i := 0; i < len(c); i++ {
		if b := c[i]; b < 0x20 || b > 0x7e || b == '"' || b == '\\' {
			return "invalid_error_code"
		}
	}
	return c
}

// tokenRequest posts a grant to the token endpoint with the client's authentication. A network error, a timeout, a
// 5xx, a malformed answer or a retry error is upstream_unavailable; a configuration error is a refusal (the admin
// fixes the client); any other OAuth error answer with a 4xx status is grantRefused.
func (s *Service) tokenRequest(ctx context.Context, p Provider, doc Discovery, form url.Values) (tokenResponse, error) {
	if err := secretSet(p); err != nil {
		return tokenResponse{}, err
	}
	secret, err := s.open(ctx, secretAAD(s.cfg.Workspace, p.ID), p.sealed)
	if err != nil {
		return tokenResponse{}, err
	}
	defer clear(secret)
	if p.ClientAuth == PrivateKeyJWT {
		a, err := s.clientAssertion(p, doc, secret)
		if err != nil {
			return tokenResponse{}, err
		}
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", a)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenResponse{}, s.unavailable("token endpoint", err)
	}
	if p.ClientAuth == ClientSecretBasic {
		// RFC 6749 §2.3.1: the client id and secret are form-encoded before Basic.
		req.SetBasicAuth(url.QueryEscape(p.ClientID), url.QueryEscape(string(secret)))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	status, hdr, rb, err := s.httpDo(ctx, p, req)
	if err != nil {
		return tokenResponse{}, s.unavailable("token endpoint", err)
	}
	var tr tokenResponse
	jerr := json.Unmarshal(rb, &tr)
	switch {
	case status >= 500:
		return tokenResponse{}, s.unavailable("token endpoint", fmt.Errorf("status %d", status))
	case status == http.StatusTooManyRequests || (status >= 400 && hdr.Get("Retry-After") != ""):
		// A rate limit (RFC 6585), whatever error its body names (Auth0 sends too_many_requests): the provider
		// asks to be asked later, which says nothing of the grant.
		return tokenResponse{}, s.unavailable("token endpoint", fmt.Errorf("status %d, retry later", status))
	case status == http.StatusOK && jerr == nil:
		return tr, nil
	case jerr != nil || tr.Error == "" || status < 400:
		return tokenResponse{}, s.unavailable("token endpoint", fmt.Errorf("status %d", status))
	}
	code := errorCode(tr.Error)
	switch {
	case slices.Contains(retryErrors, code):
		return tokenResponse{}, s.unavailable("token endpoint", fmt.Errorf("status %d, error %s", status, code))
	case slices.Contains(configurationErrors, code):
		return tokenResponse{}, s.refused("token endpoint error " + code)
	}
	return tokenResponse{}, grantRefused{code: code}
}

// clientAssertion is the private_key_jwt client assertion (RFC 7523 §3, OpenID Connect Core 1.0 §9): iss and sub the
// client id, aud the token endpoint, a fresh jti, one minute of validity, signed with the client key (PKCS #8) under
// the alg and kid of its JWK.
func (s *Service) clientAssertion(p Provider, doc Discovery, pkcs8 []byte) (string, error) {
	alg, kid, err := clientJWKHeader(p.Settings.ClientJWK)
	if err != nil {
		return "", internal("client key", err)
	}
	now := s.now()
	hdr, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": kid})
	cl, err := json.Marshal(map[string]any{"iss": p.ClientID, "sub": p.ClientID, "aud": doc.TokenEndpoint,
		"jti": b64e(random(16)), "iat": now.Unix(), "exp": now.Add(time.Minute).Unix()})
	if err != nil {
		return "", internal("client assertion", err)
	}
	in := b64e(hdr) + "." + b64e(cl)
	sig, err := signClientAssertion(pkcs8, alg, []byte(in))
	if err != nil {
		return "", internal("client key", err)
	}
	return in + "." + b64e(sig), nil
}

// verifyIDToken checks an ID token (OpenID Connect Core 1.0 §3.1.3.7; ADR-0027 §2.4): an allow-listed algorithm and
// a key from the provider's JWKS; iss the configured issuer; aud containing the client id, with azp the client id
// when present and required when there are several audiences; exp not passed and iat present, neither in the future
// nor before the round trip began (both with the skew); the nonce; auth_time not in the future, and, where a fresh
// authentication was asked for (fresh), present and not before the round trip began; for a confirmation (confirm),
// acr in acr_any and amr meeting amr_any, whichever the admin set. A sign-in or a link isn't held to them: how
// strongly people sign in is the provider's policy, and a provider that sends no amr for some sign-ins (a federated
// one) would lock those people out for no gain. A refreshed token (nonce empty) carries no nonce to check (OpenID
// Connect Core 1.0 §12.2).
func (s *Service) verifyIDToken(ctx context.Context, p Provider, doc Discovery, compact, nonce string, began time.Time, fresh, confirm bool) (claims, key, error) {
	t, err := evidence.ParseIDToken(compact)
	if err != nil {
		return claims{}, key{}, s.refused("malformed id token")
	}
	k, err := s.keyFor(ctx, p, doc, t.Kid, t.Alg)
	if err != nil {
		return claims{}, key{}, err
	}
	if err := t.VerifySignature(k.UpstreamKey); err != nil {
		return claims{}, key{}, s.refused("signature")
	}
	c := claims{IDTokenClaims: t.Claims}
	if c.Email, c.Name, err = displayClaims(compact); err != nil {
		return claims{}, key{}, s.refused("malformed id token")
	}
	now, skew := s.now(), p.Settings.Skew()
	switch {
	case c.Iss != p.Issuer:
		return claims{}, key{}, s.refused("iss")
	case c.Sub == "" || len(c.Sub) > 255:
		return claims{}, key{}, s.refused("sub")
	case !slices.Contains(c.Aud, p.ClientID):
		return claims{}, key{}, s.refused("aud")
	case len(c.Aud) > 1 && c.Azp == "":
		return claims{}, key{}, s.refused("several audiences without azp")
	case c.Azp != "" && c.Azp != p.ClientID:
		return claims{}, key{}, s.refused("azp")
	case c.Exp.IsZero() || !now.Before(c.Exp.Add(skew)):
		return claims{}, key{}, s.refused("exp")
	case c.Iat.IsZero() || c.Iat.After(now.Add(skew)) || c.Iat.Before(began.Add(-skew)):
		return claims{}, key{}, s.refused("iat")
	case nonce != "" && subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1:
		return claims{}, key{}, s.refused("nonce")
	case !c.AuthTime.IsZero() && c.AuthTime.After(now.Add(skew)):
		return claims{}, key{}, s.refused("auth_time in the future")
	case fresh && (c.AuthTime.IsZero() || c.AuthTime.Before(began.Add(-skew))):
		return claims{}, key{}, s.refused("no fresh authentication")
	case confirm && len(p.Settings.ACRAny) > 0 && !slices.Contains(p.Settings.ACRAny, c.ACR):
		return claims{}, key{}, s.refused("acr")
	case confirm && len(p.Settings.AMRAny) > 0 && !slices.ContainsFunc(c.AMR, func(m string) bool { return slices.Contains(p.Settings.AMRAny, m) }):
		return claims{}, key{}, s.refused("amr")
	}
	return c, k, nil
}

// SealRefresh seals res's refresh token for link (the backstop's recheck uses it); nil when the provider issued
// none.
func (s *Service) SealRefresh(ctx context.Context, res Result, link string) (*sealed, error) {
	if res.refresh == nil {
		return nil, nil
	}
	sl, err := s.seal(ctx, refreshAAD(s.cfg.Workspace, link), res.refresh.enc)
	if err != nil {
		return nil, err
	}
	return &sl, nil
}

// secretSet refuses a round trip at a provider whose client secret or key isn't set yet (a held change to
// client_secret_basic leaves it to a step-up change of its own): provider_secret_missing, not an internal error.
func secretSet(p Provider) error {
	if p.SecretSet {
		return nil
	}
	return kelso.New(problem.ProviderSecretMissing,
		"the identity provider's client secret isn't set; an owner or admin sets client_secret")
}
