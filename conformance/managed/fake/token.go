package fake

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/managed"
	"viakelso.com/kelso/conformance/testkit/canary"
)

const (
	grantUser     = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	grantManage   = "client_credentials"
	assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	scopeManage   = "workspaces:manage"
	allowance     = 5 // seconds, but for the end of a client authentication, which the server needn't accept late
	tokenLife     = 5 * time.Minute
)

// key finds a key of the app that still works, and its set.
func (a *app) key(kid any) (managed.JWK, string, bool) {
	for set, keys := range map[string][]managed.JWK{"manage": a.Manage, "act": a.Act} {
		for _, k := range keys {
			if k.Kid == kid {
				_, retired := a.Retired[k.Kid]
				return k, set, !retired
			}
		}
	}
	return managed.JWK{}, "", false
}

// client authenticates the app (private_key_jwt) and returns the kid and set of the key it used, and the jti, which isn't
// used up yet.
func (g *Gateway) client(f url.Values) (a *app, kid, set, jti string, _ *refusal) {
	bad := no(problem.InvalidClient, "")
	j, err := managed.ParseJWS(f.Get("client_assertion"))
	if err != nil || f.Get("client_assertion_type") != assertionType {
		return nil, "", "", "", bad
	}
	id := j.Text("iss")
	if a = g.app(id); a == nil || j.Text("sub") != id || (f.Has("client_id") && f.Get("client_id") != id) {
		return nil, "", "", "", bad
	}
	k, set, works := a.key(j.Header["kid"])
	real := g.real().Unix()
	switch {
	case set == "",
		!works && g.has("retired key"),
		g.has("client signature") && !j.Verified(k),
		g.has("client audience") && j.Claims["aud"] != g.origin,
		j.Seconds("exp") <= real, j.Seconds("exp") > real+300+allowance, j.Text("jti") == "":
		return nil, "", "", "", bad
	case set == "act" && g.has("one act key") && a.signedApart(k, f.Get("assertion")):
		return nil, "", "", "", no(problem.KeysDiffer, "")
	}
	return a, k.Kid, set, j.Text("jti"), nil
}

// signedApart says whether the assertion is signed with another working act key than the client authentication. One with
// any other fault is left to the check of the assertion.
func (a *app) signedApart(client managed.JWK, assertion string) bool {
	j, err := managed.ParseJWS(assertion)
	if err != nil {
		return false
	}
	k, set, works := a.key(j.Header["kid"])
	return set == "act" && works && k.Kid != client.Kid && j.Verified(k)
}

// spend marks a jti as used. It reports false when it was, if that counts. Each kind of signature has its own record.
func (g *Gateway) spend(kind, who, jti string, counts bool) bool {
	if g.used(kind, who, jti) && counts {
		return false
	}
	g.s.Used[kind+" "+who+" "+jti] = true
	return true
}

func (g *Gateway) used(kind, who, jti string) bool { return g.s.Used[kind+" "+who+" "+jti] }

// proof checks a DPoP proof and returns the thumbprint of its key.
func (g *Gateway) proof(r *http.Request, access string) (string, *refusal) {
	bad := no(problem.Unauthenticated, "")
	if len(r.Header.Values("DPoP")) != 1 {
		return "", bad
	}
	j, err := managed.ParseJWS(r.Header.Get("DPoP"))
	if err != nil {
		return "", bad
	}
	m, _ := j.Header["jwk"].(map[string]any)
	k := headerKey(j)
	iat, real := j.Seconds("iat"), g.real().Unix()
	switch {
	case j.Header["typ"] != "dpop+jwt", m["d"] != nil,
		g.has("proof signature") && !j.Verified(k),
		g.has("proof request") && (j.Text("htm") != r.Method || j.Text("htu") != g.origin+r.URL.EscapedPath()),
		g.has("proof token") && access != "" && j.Text("ath") != managed.Hash(access),
		iat < real-60 || iat > real+allowance, j.Text("jti") == "":
		return "", bad
	case j.Text("nonce") != g.nonce:
		return "", &refusal{code: problem.InvalidDPoP, detail: "use_dpop_nonce", nonce: true, oauth: "use_dpop_nonce"}
	case !g.spend("proof", k.Thumbprint(), j.Text("jti"), g.has("proof replay")):
		return "", bad
	}
	return k.Thumbprint(), nil
}

// headerKey is the public key a JWS brings along.
func headerKey(j *managed.JWS) managed.JWK {
	m, _ := j.Header["jwk"].(map[string]any)
	text := func(k string) string { s, _ := m[k].(string); return s }
	return managed.JWK{Kty: text("kty"), Crv: text("crv"), X: text("x"), Y: text("y")}
}

// tokenRequest is a request whose caller, proof and assertion are good. Whether it gets a token is the live check's.
type tokenRequest struct {
	a         *app
	t         *token
	assertion *managed.JWS // nil for a management token
	work      string       // kelso_work
}

// admit checks what a token request carries, and then uses up its signatures. Nothing it refuses depends on the state of the
// app, the workspace or the user.
func (g *Gateway) admit(r *http.Request, f url.Values, e *managed.Entry) (*tokenRequest, *refusal) {
	a, kid, set, jti, bad := g.client(f)
	if bad != nil {
		return nil, bad
	}
	jkt, bad := g.proof(r, "")
	if bad != nil {
		if !bad.nonce {
			bad.oauth = "invalid_dpop_proof"
		}
		return nil, bad
	}
	invalid := func(name string) *refusal { return &refusal{oauth: name} }
	q := &tokenRequest{a: a, t: &token{App: a.ClientID, Kid: kid, JKT: jkt, Until: g.now().Add(tokenLife)}}
	grant := f.Get("grant_type")
	if want := map[string]string{grantUser: "act", grantManage: "manage"}[grant]; want == "" {
		return nil, invalid("unsupported_grant_type")
	} else if want != set && g.has("key set") {
		return nil, no(problem.InvalidClient, "")
	}
	if res := f.Get("resource"); res != "" && res != g.origin+"/v1" {
		return nil, invalid("invalid_target")
	}
	if grant == grantManage {
		if f.Get("scope") != scopeManage {
			return nil, invalid("invalid_scope")
		}
		if !g.spend("client", a.ClientID, jti, g.has("client replay")) {
			return nil, no(problem.InvalidClient, "")
		}
		q.t.Scopes = []string{scopeManage}
		return q, nil
	}
	if f.Has("scope") && g.has("scope beside") {
		return nil, invalid("invalid_request")
	}
	j, detail := g.assertion(a, f.Get("assertion"))
	if detail != "" {
		return nil, no(problem.AssertionInvalid, detail)
	}
	if bad := g.badWork(f); bad != nil {
		return nil, bad
	}
	q.work = f.Get("kelso_work")
	switch { // both signatures are used up, or none
	case g.used("client", a.ClientID, jti) && g.has("client replay"):
		return nil, no(problem.InvalidClient, "")
	case !g.spend("assertion", a.ClientID, j.Text("jti"), g.has("assertion replay")):
		return nil, no(problem.AssertionInvalid, "jti")
	}
	g.spend("client", a.ClientID, jti, false)
	e.User, e.Workspace = j.Text("sub"), j.Text("wsp")
	q.assertion, q.t.Scopes = j, strings.Fields(j.Text("scope"))
	return q, nil
}

// issue makes the live check and gives the token.
func (g *Gateway) issue(q *tokenRequest, e *managed.Entry) (map[string]any, *refusal) {
	a, t := q.a, q.t
	m := map[string]any{"history": g.s.History}
	if j := q.assertion; j == nil {
		if bad := g.live(a); bad != nil {
			return nil, bad
		}
	} else {
		w, bad := g.owned(a, j.Text("wsp"))
		if bad != nil {
			return nil, bad
		}
		if bad := g.live(a); bad != nil {
			return nil, bad
		}
		if bad := g.usable(w); bad != nil {
			return nil, bad
		}
		u, bad := g.member(w, j.Text("sub"))
		if bad != nil {
			return nil, bad
		}
		for _, s := range t.Scopes {
			if g.has("ceiling scope") && !slices.Contains(a.Ceiling.Scopes, s) {
				return nil, no(problem.CeilingDenied, s)
			}
		}
		if !g.counts(&g.s.Users, a, w.ID+" "+u.ID, a.Ceiling.Users) && g.has("limit users") {
			return nil, no(problem.AppLimitReached, "users")
		}
		t.Workspace, t.User = w.ID, u.ID
		g.startWork(w, u, t, q.work, e, m)
	}
	return g.give(t, m), nil
}

// give makes a token and adds it to the answer.
func (g *Gateway) give(t *token, m map[string]any) map[string]any {
	value := canary.New("at") + managed.Random(20)
	g.s.Tokens[managed.Hash(value)] = t
	m["access_token"], m["token_type"], m["expires_in"], m["scope"] = value, "DPoP", int(tokenLife.Seconds()), strings.Join(t.Scopes, " ")
	return m
}

// assertion checks profile v1, except whether it was used before, and names the wrong part, "" for none (37 Acting for a user).
func (g *Gateway) assertion(a *app, s string) (*managed.JWS, string) {
	j, err := managed.ParseJWS(s)
	if err != nil {
		return nil, "claims"
	}
	if j.Header["typ"] != "kelso-user-assertion-v1+jwt" && g.has("assertion type") {
		return nil, "typ"
	}
	if j.Header["alg"] != "ES256" && j.Header["alg"] != "EdDSA" {
		return nil, "alg"
	}
	k, set, works := a.key(j.Header["kid"])
	if set == "" || !works || (set != "act" && g.has("assertion key set")) {
		return nil, "kid"
	}
	if len(j.Header) != 3 {
		return nil, "claims"
	}
	if !j.Verified(k) && g.has("assertion signature") {
		return nil, "signature"
	}
	for c := range j.Claims {
		if !slices.Contains([]string{"iss", "aud", "sub", "wsp", "scope", "iat", "exp", "jti"}, c) && g.has("assertion unknown claim") {
			return nil, "claims"
		}
	}
	real, iat, exp := g.real().Unix(), j.Seconds("iat"), j.Seconds("exp")
	clock := g.has("assertion clock")
	switch {
	case j.Claims["iss"] != a.ClientID && g.has("assertion issuer"):
		return nil, "iss"
	case j.Claims["aud"] != g.origin && g.has("assertion audience"):
		return nil, "aud"
	case !externalID.MatchString(j.Text("sub")):
		return nil, "sub"
	case !workspaceID.MatchString(j.Text("wsp")):
		return nil, "wsp"
	case !scopeList.MatchString(j.Text("scope")):
		return nil, "scope"
	case iat == 0 || (clock && iat > real+allowance):
		return nil, "iat"
	case exp <= iat || (g.has("assertion lifetime") && exp > iat+300) || (clock && exp <= real-allowance):
		return nil, "exp"
	case !jtiForm.MatchString(j.Text("jti")):
		return nil, "jti"
	}
	return j, ""
}

// The live check, in the order of design 37: ownership, the app's stop, the workspace's state, the user, the ceiling.

// owned finds a workspace of the app. Another app's looks like none.
func (g *Gateway) owned(a *app, id string) (*workspace, *refusal) {
	if g.blind && g.has("blind") {
		return nil, no(problem.CheckUnavailable, "")
	}
	if a.Stopped && !g.has("ownership first") {
		return nil, no(problem.AppStopped, "")
	}
	w := g.workspace(id)
	if w == nil || (w.App != a.ClientID && g.has("ownership")) {
		return nil, no(problem.WorkspaceUnknown, "")
	}
	return w, nil
}

func (g *Gateway) live(a *app) *refusal {
	if g.blind && g.has("blind") {
		return no(problem.CheckUnavailable, "")
	}
	if a.Stopped && g.has("stop") {
		return no(problem.AppStopped, "")
	}
	return nil
}

// refuseState is the code of a state that doesn't allow the request.
func (g *Gateway) refuseState(w *workspace) *refusal {
	switch w.State {
	case "creating":
		return no(problem.WorkspaceCreating, "")
	case "suspended":
		return no(problem.WorkspaceSuspended, w.suspendedBy())
	case "deleting":
		can := g.now().Before(w.GraceUntil)
		return &refusal{code: problem.WorkspaceDeleting, detail: w.DeletedBy, canPass: &can}
	default:
		return no(problem.WorkspaceDeleted, "")
	}
}

func (g *Gateway) usable(w *workspace) *refusal {
	if w.State == "active" || !g.has("workspace state") {
		return nil
	}
	return g.refuseState(w)
}

// member finds a user who can be acted for.
func (g *Gateway) member(w *workspace, external string) (*user, *refusal) {
	u := w.user(external)
	if u == nil && !g.has("user removed") {
		for _, x := range w.Users {
			if x.ExternalID == external {
				u = x
			}
		}
	}
	if u == nil {
		return nil, no(problem.UserUnknown, "")
	}
	if u.Disabled && g.has("user disabled") {
		return nil, no(problem.UserDisabled, "")
	}
	return u, nil
}
