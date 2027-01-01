package managed

import (
	"context"
	"encoding/json"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// VerifyActing authenticates only the act set. Neither signature is spent until the proof and both signatures agree.
func (r *Registry) VerifyActing(ctx context.Context, issuer, assertionType, assertion string) (tokens.ActingClient, error) {
	c, err := r.VerifyClient(ctx, SetAct, issuer, assertionType, assertion)
	if err != nil {
		return tokens.ActingClient{}, err
	}
	out := tokens.ActingClient{App: c.App, Kid: c.Kid, Spend: func(ctx context.Context) error { return r.Spend(ctx, c) }, CountUser: func(ctx context.Context, wsp core.WorkspaceID, user core.PrincipalID) error {
		return r.CountUser(ctx, c.App, wsp, user)
	}}
	out.Assertion = func(ctx context.Context, raw string) (*tokens.UserAssertion, func(context.Context) error, error) {
		invalid := func(detail string) (*tokens.UserAssertion, func(context.Context) error, error) {
			return nil, nil, kelso.New(problem.AssertionInvalid, detail)
		}
		a, err := tokens.ParseUserAssertion(raw)
		if err != nil {
			return invalid(err.Error())
		}
		var cutoff time.Time
		var public []map[string]string
		if err := r.cfg.Identity.WithAppClient(ctx, func(q *identitydb.Queries) error {
			var err error
			cutoff, err = q.GetManagedRestoreCutoff(ctx)
			if err != nil {
				return err
			}
			keys, err := q.ListManagingAppKeys(ctx, string(c.App))
			if err != nil {
				return err
			}
			for _, k := range keys {
				if Set(k.KeySet) != SetAct || k.RetiredAt != nil {
					continue
				}
				var jwk map[string]string
				if err := json.Unmarshal(k.Jwk, &jwk); err != nil {
					return err
				}
				jwk["kid"] = k.Kid
				public = append(public, jwk)
			}
			return nil
		}); err != nil {
			return nil, nil, core.CheckUnavailable(err)
		}
		if len(public) == 0 {
			return invalid("kid")
		}
		rawKeys, err := json.Marshal(map[string]any{"keys": public})
		if err != nil {
			return nil, nil, core.CheckUnavailable(err)
		}
		keys, err := tokens.ParseClientJWKS(rawKeys)
		if err != nil {
			return nil, nil, core.CheckUnavailable(err)
		}
		if err := a.Verify(keys, string(c.App), issuer, r.now()); err != nil {
			return invalid(err.Error())
		}
		if !a.AfterRestore(cutoff) {
			return invalid("iat")
		}
		if a.KeyID != c.Kid {
			return nil, nil, kelso.New(problem.KeysDiffer, "")
		}
		signed := Signed{App: c.App, Kid: a.KeyID, Kind: KindAssertion, jti: a.JTIHash(), exp: a.Expiry()}
		return a, func(ctx context.Context) error { return r.Spend(ctx, c, signed) }, nil
	}
	return out, nil
}
