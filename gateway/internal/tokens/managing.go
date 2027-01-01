package tokens

import (
	"context"
	"errors"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// The management token of a managing app (37 Acting for a user): what opens the management routes, and nothing else. It
// belongs to no user, so it has no family: the token names the app and the key it was issued with, and both are looked up at
// every use. So a stop and a retired key count at once.

const (
	// managingTyp keeps it apart from an access token, whatever else the two have in common: each verifier refuses the
	// other's type.
	managingTyp = "kelso-app+jwt"
	// ManagingTTL is how long a management token lives. There is no refresh token.
	ManagingTTL = 5 * time.Minute
)

// ManagingApps answers for the managing apps (managed.Registry).
type ManagingApps interface {
	// VerifyManaging verifies a client authentication with a working key of an app's manage set. Nothing is used up by it.
	// Every refusal is invalid_client without a cause.
	VerifyManaging(ctx context.Context, issuer, assertionType, assertion string) (ManagingClient, error)
	// MayManage is the live check for the management routes: unauthenticated when the key doesn't work any more, app_stopped.
	MayManage(ctx context.Context, app core.AppID, kid string, issued time.Time) error
}

// ManagingClient is a managing app that authenticated.
type ManagingClient struct {
	App core.AppID
	Kid string
	// Issue uses the client authentication up, for a token bound to the DPoP key with this thumbprint, makes the live check
	// and logs the token. It is invalid_client when it was used before. The history is the one the check read.
	Issue func(ctx context.Context, jkt string) (history string, err error)
}

// managingClaims are the claims of a management token.
type managingClaims struct {
	Iss   string    `json:"iss"`
	Sub   string    `json:"sub"` // the app
	Aud   string    `json:"aud"`
	Exp   int64     `json:"exp"`
	Iat   int64     `json:"iat"`
	Jti   string    `json:"jti"`
	Scope string    `json:"scope"`
	Cnf   *cnfClaim `json:"cnf"`
	Kid   string    `json:"kelso_kid"` // the app's key it was issued with
}

// grantManaging is the client_credentials grant. Home's keys sign the token: the app belongs to no workspace.
func (s *Service) grantManaging(ctx context.Context, home core.WorkspaceID, req core.TokenRequest) (core.TokenResult, error) {
	refused := func(err error) (core.TokenResult, error) { return core.TokenResult{}, asOAuth(err) }
	if lacks, err := s.proofLacksNonce(ctx, home, req.DPoP); err != nil {
		return refused(err)
	} else if lacks {
		return refused(s.dpopOAuthErr(ctx, home, errUseNonce))
	}
	c, err := s.managing.VerifyManaging(ctx, s.issuer, req.ClientAssertionType, req.ClientAssertion)
	if err != nil {
		return refused(err)
	}
	if req.ClientID != "" && req.ClientID != string(c.App) {
		return refused(kelso.New(problem.InvalidClient, ""))
	}
	if req.DPoP == "" {
		return refused(oauthErr("invalid_dpop_proof", "proof required"))
	}
	pr, err := s.tokenProof(ctx, home, req)
	if err != nil {
		return refused(err)
	}
	if req.Resource != "" && req.Resource != s.issuer+"/v1" {
		return refused(oauthErr("invalid_target", "resource"))
	}
	if req.Scope != core.ScopeWorkspacesManage {
		return refused(oauthErr("invalid_scope", "scope"))
	}
	if err := s.spendOAuth(pr); err != nil {
		return refused(err)
	}
	history, err := c.Issue(ctx, pr.jkt)
	if kelso.CodeOf(err) == problem.Unauthenticated { // retired since
		err = kelso.New(problem.InvalidClient, "")
	}
	if err != nil {
		return refused(err)
	}
	now := s.now()
	tok, err := s.sign(ctx, home, managingTyp, managingClaims{Iss: s.issuer, Sub: string(c.App), Aud: s.issuer + "/v1",
		Exp: now.Add(ManagingTTL).Unix(), Iat: now.Unix(), Jti: ids.New("at_"), Scope: core.ScopeWorkspacesManage,
		Cnf: &cnfClaim{JKT: pr.jkt}, Kid: c.Kid})
	if err != nil {
		return refused(err)
	}
	return core.TokenResult{AccessToken: tok, TokenType: "DPoP", ExpiresIn: int(ManagingTTL / time.Second),
		Scope: core.ScopeWorkspacesManage, History: history}, nil
}

// IsManaging reports whether token calls itself a management token. Nothing of it is verified.
func IsManaging(token string) bool {
	j, err := parseJWS(token)
	return err == nil && j.header.Typ == managingTyp
}

// VerifyManaging verifies a management token with its DPoP proof, and makes the live check. Every refusal that is about the
// token or the proof is unauthenticated without a cause, but for a nonce the client has to use. Once both are proven the
// caller is answered also with a refusal of the live check, so that it counts for the app.
func (s *Service) VerifyManaging(ctx context.Context, home core.WorkspaceID, req core.AccessRequest) (core.ManagingCaller, error) {
	none := core.ManagingCaller{}
	refused := kelso.New(problem.Unauthenticated, "")
	j, err := parseJWS(req.Token)
	if s.managing == nil || err != nil || j.header.Typ != managingTyp || j.header.Kid == "" || len(j.header.Kid) > 64 || j.header.JWK != nil {
		return none, refused
	}
	key, fresh, err := s.verifier(ctx, home, j.header.Kid)
	if err != nil && !errors.Is(err, errJWSSig) {
		return none, core.CheckUnavailable(err)
	}
	if err != nil || j.verify(key) != nil {
		return none, refused
	}
	s.vkeys.store(home, fresh)
	var c managingClaims
	now := s.now()
	if strictJSON(j.payload, &c) != nil || c.Iss != s.issuer || c.Aud != s.issuer+"/v1" || c.Scope != core.ScopeWorkspacesManage ||
		ids.Check(ids.PrefixApp, c.Sub) != nil || c.Kid == "" || c.Cnf == nil || !validJKT(c.Cnf.JKT) ||
		now.Unix() >= c.Exp || c.Iat > now.Add(proofFutureMax).Unix() {
		return none, refused
	}
	if !strings.EqualFold(req.Scheme, "DPoP") || req.DPoP == "" {
		return none, refused
	}
	pr, err := s.verifyProof(ctx, proofInput{wsp: home, proof: req.DPoP, method: req.Method, url: req.URL, accessToken: req.Token})
	switch {
	case errors.Is(err, errUseNonce):
		return none, &kelso.Error{Code: problem.InvalidDPoP, Detail: "use_dpop_nonce", Err: &core.NonceWanted{Workspace: home}}
	case errors.Is(err, errProof):
		return none, refused
	case err != nil:
		return none, core.CheckUnavailable(err)
	case pr.jkt != c.Cnf.JKT || s.spend(&pr) != nil:
		return none, refused
	}
	by := core.ManagingCaller{App: core.AppID(c.Sub), Kid: c.Kid}
	return by, s.managing.MayManage(ctx, by.App, by.Kid, time.Unix(c.Iat, 0))
}

// ActingClient authenticated with an act key. Its closures keep app-wide replay and limits on the identity side.
type ActingClient struct {
	App       core.AppID
	Kid       string
	Spend     func(context.Context) error
	Assertion func(context.Context, string) (*UserAssertion, func(context.Context) error, error)
	CountUser func(context.Context, core.WorkspaceID, core.PrincipalID) error
}

// AssertingApps authenticates the act set without admitting manage keys or spending a mismatched pair of signatures.
type AssertingApps interface {
	VerifyActing(context.Context, string, string, string) (ActingClient, error)
}
