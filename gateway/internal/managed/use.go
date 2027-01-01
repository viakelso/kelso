package managed

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// Kind is what a signature of an app was made for. Each kind has its own record of used ones.
type Kind string

// The kinds of signature used across all workspaces of an app.
const (
	KindClient    Kind = "client"
	KindAssertion Kind = "assertion"
	KindDecision  Kind = "decision"
)

// Limit is an hourly limit, as the refusal's detail names it.
type Limit string

// The two limits (37 The ceiling and the stop).
const (
	LimitUsers        Limit = "users"
	LimitDestructions Limit = "destructions"
)

const (
	countedFor = time.Hour
	// clockSpread is how long a used signature is remembered beyond its end, for gateways whose clocks differ.
	clockSpread = time.Minute
)

// Signed is a signature of an app that was verified and not yet used up. Kid lets the caller see that all signatures of one
// request were made with the same key.
type Signed struct {
	App  core.AppID
	Kid  string
	Kind Kind

	jti []byte
	exp time.Time
}

// VerifyClient verifies an app's client authentication with the working keys of one set, for this gateway's issuer. It says
// nothing about whether the app is stopped: the live check does. Nothing is used up until Spend. Every refusal is
// invalid_client without a cause.
func (r *Registry) VerifyClient(ctx context.Context, set Set, issuer, assertionType, assertion string) (Signed, error) {
	refused := kelso.New(problem.InvalidClient, "")
	a, err := tokens.ParseClientAssertion(assertionType, assertion)
	if err != nil || a.KeyID == "" {
		return Signed{}, refused
	}
	var cutoff time.Time
	var working []map[string]string // the one key the header names, if it works and is of the set
	if err := r.cfg.Identity.WithAppClient(ctx, func(q *identitydb.Queries) error {
		var err error
		cutoff, err = q.GetManagedRestoreCutoff(ctx)
		if err != nil {
			return err
		}
		keys, err := q.ListManagingAppKeys(ctx, a.ClientID)
		for _, k := range keys {
			if k.Kid != a.KeyID || Set(k.KeySet) != set || k.RetiredAt != nil {
				continue
			}
			jwk := map[string]string{}
			if err := json.Unmarshal(k.Jwk, &jwk); err != nil {
				return err
			}
			jwk["kid"] = k.Kid // kept beside the key, not in it
			working = append(working, jwk)
		}
		return err
	}); err != nil {
		return Signed{}, core.CheckUnavailable(err)
	}
	if len(working) == 0 {
		return Signed{}, refused
	}
	raw, err := json.Marshal(map[string]any{"keys": working})
	if err != nil {
		return Signed{}, kelso.Wrap(problem.Internal, err, "")
	}
	keys, err := tokens.ParseClientJWKS(raw)
	if err != nil {
		return Signed{}, kelso.Wrap(problem.Internal, err, "")
	}
	if a.Verify(keys, issuer, r.now()) != nil || !a.AfterRestore(cutoff) || !tokens.IssuedAfterRestore(r.now(), cutoff) {
		return Signed{}, refused
	}
	return Signed{App: core.AppID(a.ClientID), Kid: a.KeyID, Kind: KindClient, jti: a.JTIHash(), exp: a.Expiry()}, nil
}

var errUsed = errors.New("managed: used before, or too late to tell")

// Spend uses up the signatures of one request, which are all of one app, all or none, so that none is accepted again in any
// workspace of the app. A signature that was verified in time but comes here after its record could be gone is refused:
// nobody could say any more whether it was used.
func (r *Registry) Spend(ctx context.Context, all ...Signed) error {
	if len(all) == 0 {
		return kelso.New(problem.Internal, "")
	}
	return r.spend(ctx, nil, all...)
}

// spend is Spend, and runs then, if any, in the same transaction.
func (r *Registry) spend(ctx context.Context, then func(*identitydb.Queries) (*core.AuditEntry, error), all ...Signed) error {
	var used Kind
	err := r.txIn(ctx, r.lineOf(all[0].App), func(q *identitydb.Queries, now time.Time) (*core.AuditEntry, error) {
		for _, s := range all { // now is one time for both, after the wait for a connection
			forgotten := s.exp.Add(clockSpread)
			if !now.Before(forgotten) {
				used = s.Kind
				return nil, errUsed
			}
			if err := q.PruneManagingAppJTIs(ctx, string(s.App), now); err != nil {
				return nil, err
			}
			n, err := q.SpendManagingAppJTI(ctx, string(s.App), string(s.Kind), s.jti, forgotten)
			if err != nil {
				return nil, err
			}
			if n == 0 {
				used = s.Kind
				return nil, errUsed
			}
		}
		if then == nil {
			return nil, nil
		}
		return then(q)
	})
	switch {
	case errors.Is(err, errUsed) && used == KindDecision:
		return kelso.New(problem.ClientDecisionInvalid, "replayed")
	case errors.Is(err, errUsed) && used == KindAssertion:
		return kelso.New(problem.AssertionInvalid, "jti")
	case errors.Is(err, errUsed):
		return kelso.New(problem.InvalidClient, "")
	case err != nil:
		return core.CheckUnavailable(err)
	}
	return nil
}

// CountUser takes the user's place in the app's hourly limit, before a token is given out for them. A place holds for an hour
// from the last token. Whoever has one is never refused because of others.
func (r *Registry) CountUser(ctx context.Context, app core.AppID, wsp core.WorkspaceID, user core.PrincipalID) error {
	return r.count(ctx, app, LimitUsers, string(wsp)+" "+string(user))
}

// CountDestruction takes the workspace's place in the app's hourly limit, before something is destroyed there.
func (r *Registry) CountDestruction(ctx context.Context, app core.AppID, wsp core.WorkspaceID) error {
	return r.count(ctx, app, LimitDestructions, string(wsp))
}

// count takes or keeps a place in one transaction. A place is taken before what it is for happens, so an outcome that nobody
// learned of counts, and the repeated request takes no second one.
func (r *Registry) count(ctx context.Context, app core.AppID, limit Limit, what string) error {
	h := sha256.Sum256([]byte(what))
	var refusal *kelso.Error
	alert, most := false, 0
	err := r.txIn(ctx, r.lineOf(app), func(q *identitydb.Queries, now time.Time) (*core.AuditEntry, error) {
		since := now.Add(-countedFor)
		keep := func() (bool, error) {
			n, err := q.KeepManagingAppPlace(ctx, identitydb.KeepManagingAppPlaceParams{Now: now, AppID: string(app), Limited: string(limit), Counted: h[:], Since: since})
			return n > 0, err
		}
		if kept, err := keep(); kept || err != nil {
			return nil, err
		}
		a, err := q.GetManagingAppForUpdate(ctx, string(app))
		if err != nil {
			return nil, found(err)
		}
		if kept, err := keep(); kept || err != nil { // by the same request, sent twice at once
			return nil, err
		}
		if err := q.PruneManagingAppCounts(ctx, string(app), string(limit), since); err != nil {
			return nil, err
		}
		most = int(a.UsersPerHour)
		if limit == LimitDestructions {
			most = int(a.DestructionsPerHour)
		}
		if most != Unlimited {
			p, err := q.ManagingAppPlaces(ctx, int32(most), string(app), string(limit)) //nolint:gosec // G115: read from an integer
			if err != nil {
				return nil, err
			}
			if p.Taken >= int64(most) {
				refusal = &kelso.Error{Code: problem.AppLimitReached, Detail: string(limit), RetryAfter: max(p.FreeAfter.Sub(since), time.Second)}
				n, err := q.ManagingAppAlerted(ctx, string(limit), now, string(app), since)
				if err != nil || n == 0 {
					return nil, err
				}
				alert = true
				return &core.AuditEntry{Event: EventLimitReached, Fields: map[string]any{"app": string(app), "limit": string(limit),
					"per_hour": most, "via": "app"}}, nil
			}
		}
		return nil, q.TakeManagingAppPlace(ctx, string(app), string(limit), h[:], now)
	})
	if err != nil {
		return core.CheckUnavailable(err)
	}
	if alert {
		r.cfg.Log.Error("a managing app reached an hourly limit; its requests over it are refused", "app", string(app),
			"limit", string(limit), "per_hour", most)
	}
	if refusal != nil {
		return refusal
	}
	return nil
}
