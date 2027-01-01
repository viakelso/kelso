package managed

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// DecisionConfig joins ordinary client approvals with the managing app's live act set and ceiling.
type DecisionConfig struct {
	Registry *Registry
	Store    *store.Store
	Live     core.ManagedStandings
	Ordinary core.ClientDecisions
	Issuer   string
	KeysSeen func(context.Context, core.WorkspaceID, core.AppID, tokens.ClientKeys) error
}

// DecisionClients implements the same statement and decision protocol for people without a kelso account.
type DecisionClients struct {
	cfg       DecisionConfig
	standing  *core.Standing
	workspace core.WorkspaceID
}

var _ core.ClientDecisions = (*DecisionClients)(nil)
var _ core.ClientDecisionSnapshotter = (*DecisionClients)(nil)

// NewDecisionClients keeps identity reads outside workspace transactions, including execution's re-decision.
func NewDecisionClients(cfg DecisionConfig) (*DecisionClients, error) {
	if cfg.Registry == nil || cfg.Store == nil || cfg.Live == nil || cfg.Ordinary == nil || cfg.Issuer == "" || cfg.KeysSeen == nil {
		return nil, errors.New("managed: Registry, Store, Live, Ordinary, Issuer and KeysSeen are required for client decisions")
	}
	return &DecisionClients{cfg: cfg}, nil
}

// Snapshot reads global settings once before a workspace transaction; its result reads only the workspace side.
func (d *DecisionClients) Snapshot(ctx context.Context, wsp core.WorkspaceID) (core.ClientDecisions, error) {
	st := d.cfg.Live.Standing(ctx, wsp)
	if st.Refusal != nil {
		return nil, st.Refusal
	}
	if st.App == "" {
		return d.cfg.Ordinary, nil
	}
	next := *d
	next.standing, next.workspace = &st, wsp
	return &next, nil
}

// DecisionClient gets the setting from the operator's current approval scope, rather than a workspace admin.
func (d *DecisionClients) DecisionClient(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, app core.AppID) (core.AppClient, error) {
	if d.standing == nil {
		if q != nil {
			side, err := q.GetManagedSide(ctx, string(wsp))
			if err != nil {
				return core.AppClient{}, core.CheckUnavailable(err)
			}
			if side.Manager != "" {
				return core.AppClient{}, core.CheckUnavailable(nil)
			}
			return d.cfg.Ordinary.DecisionClient(ctx, q, wsp, app)
		}
		current, err := d.Snapshot(ctx, wsp)
		if err != nil {
			return core.AppClient{}, err
		}
		return current.DecisionClient(ctx, nil, wsp, app)
	}
	st := *d.standing
	if wsp != d.workspace || app != st.App {
		return core.AppClient{}, kelso.New(problem.ClientApprovalDisabled, "")
	}
	read := func(q *store.Queries) error {
		side, err := q.GetManagedSide(ctx, string(wsp))
		if err != nil {
			return core.CheckUnavailable(err)
		}
		_, refusal := st.Check(core.ManagedSide{App: core.AppID(side.Manager), History: side.History, NoToken: true})
		if refusal != nil {
			return refusal
		}
		return nil
	}
	var err error
	if q != nil {
		err = read(q)
	} else {
		err = d.cfg.Store.WithWorkspace(ctx, wsp, read)
	}
	if err != nil {
		return core.AppClient{}, err
	}
	if st.Ceiling == nil || !st.Ceiling.AllowsScope(core.ScopeApprovalsDecide) {
		return core.AppClient{}, kelso.New(problem.ClientApprovalDisabled, "")
	}
	return core.AppClient{App: app, ClientID: string(app), Scopes: slices.Clone(st.Ceiling.Scopes), SignedApprovalDecisions: true}, nil
}

// InboxClients lists no extra managed inbox: products read their own requests and approvals:read_all is not offered.
func (d *DecisionClients) InboxClients(ctx context.Context, wsp core.WorkspaceID) ([]string, error) {
	current, err := d.Snapshot(ctx, wsp)
	if err != nil {
		return nil, err
	}
	if next, ok := current.(*DecisionClients); ok && next.standing != nil {
		return nil, nil
	}
	return current.InboxClients(ctx, wsp)
}

func managedDecisionInvalid(err error) error {
	detail := tokens.ErrDecisionSignature.Error()
	for _, check := range []error{tokens.ErrDecisionClaims, tokens.ErrDecisionExpired, tokens.ErrDecisionStepUpStale} {
		if errors.Is(err, check) {
			detail = check.Error()
		}
	}
	return kelso.New(problem.ClientDecisionInvalid, detail)
}

// VerifyDecision checks only the live act set. The approval service spends the returned global replay record after
// eligibility checks, before its final workspace transaction; it also keeps the workspace's transactional check.
func (d *DecisionClients) VerifyDecision(ctx context.Context, wsp core.WorkspaceID, app core.AppID, compact string, want core.ClientDecisionWant) (core.ClientDecision, error) {
	current, err := d.Snapshot(ctx, wsp)
	if err != nil {
		return core.ClientDecision{}, err
	}
	next, managed := current.(*DecisionClients)
	if !managed {
		return current.VerifyDecision(ctx, wsp, app, compact, want)
	}
	client, err := next.DecisionClient(ctx, nil, wsp, app)
	if err != nil {
		return core.ClientDecision{}, err
	}
	decision, err := tokens.ParseClientDecision(compact)
	if err != nil {
		return core.ClientDecision{}, managedDecisionInvalid(err)
	}
	if decision.ClientID != string(app) {
		return core.ClientDecision{}, managedDecisionInvalid(tokens.ErrDecisionClaims)
	}
	keys, err := d.cfg.Registry.actKeys(ctx, app)
	if err != nil {
		return core.ClientDecision{}, err
	}
	if decision.VerifySignature(keys) != nil {
		return core.ClientDecision{}, managedDecisionInvalid(tokens.ErrDecisionSignature)
	}
	if err := decision.Check(tokens.DecisionCheck{Issuer: d.cfg.Issuer, Client: string(app), Subject: string(want.User), Approval: string(want.Approval), MaxAge: client.MaxAge(), Now: d.cfg.Registry.now()}); err != nil {
		return core.ClientDecision{}, managedDecisionInvalid(err)
	}
	if err := d.cfg.KeysSeen(ctx, wsp, app, keys); err != nil {
		return core.ClientDecision{}, err
	}
	out := core.ClientDecision{App: app, JWS: compact, Decision: decision.Decision(), StatementHash: decision.StatementHash(), AMR: decision.AMR(), JTIHash: decision.JTIHash(), Expiry: decision.Expiry(), KeyID: decision.KeyID, KeyThumbprint: decision.KeyThumbprint(), KeyJWK: decision.KeyJWK()}
	if at, ok := decision.AuthTime(); ok {
		out.AuthTime = at
	}
	signed := Signed{App: app, Kid: decision.KeyID, Kind: KindDecision, jti: out.JTIHash, exp: out.Expiry}
	out.Spend = func(ctx context.Context) error { return d.cfg.Registry.Spend(ctx, signed) }
	return out, nil
}

func (r *Registry) actKeys(ctx context.Context, app core.AppID) (tokens.ClientKeys, error) {
	var public []map[string]string
	if err := r.cfg.Identity.WithManagingApp(ctx, string(app), func(q *identitydb.Queries) error {
		keys, err := q.ListManagingAppKeys(ctx, string(app))
		if err != nil {
			return err
		}
		for _, key := range keys {
			if Set(key.KeySet) != SetAct || key.RetiredAt != nil {
				continue
			}
			var jwk map[string]string
			if err := json.Unmarshal(key.Jwk, &jwk); err != nil {
				return err
			}
			jwk["kid"] = key.Kid
			public = append(public, jwk)
		}
		return nil
	}); err != nil {
		return tokens.ClientKeys{}, core.CheckUnavailable(err)
	}
	if len(public) == 0 {
		return tokens.ClientKeys{}, managedDecisionInvalid(tokens.ErrDecisionSignature)
	}
	raw, err := json.Marshal(map[string]any{"keys": public})
	if err != nil {
		return tokens.ClientKeys{}, core.CheckUnavailable(err)
	}
	keys, err := tokens.ParseClientJWKS(raw)
	if err != nil {
		return tokens.ClientKeys{}, core.CheckUnavailable(err)
	}
	return keys, nil
}
