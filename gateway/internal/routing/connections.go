// Package routing knows where a connection lives: the connection records in the store (the catalog's source), the
// broker that holds each record, and the choice of broker for an execution (core.BrokerRouter over the tunnel hub).
package routing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Tx runs fn in a transaction scoped to a workspace (store.Store.WithWorkspace).
type Tx func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error

// Connections reads connection records from the store. It implements catalog.Connections.
type Connections struct{ tx Tx }

var _ catalog.Connections = (*Connections)(nil)

// NewConnections returns a store-backed connection source.
func NewConnections(tx Tx) *Connections { return &Connections{tx: tx} }

// List returns every connection of the workspace that isn't removed.
func (c *Connections) List(ctx context.Context, wsp core.WorkspaceID) ([]catalog.Connection, error) {
	var out []catalog.Connection
	err := c.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ConnectionList(ctx, string(wsp))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		groups, err := groupsOf(ctx, q, wsp)
		if err != nil {
			return err
		}
		allowed, err := q.WorkspaceSharedPersonAccounts(ctx, string(wsp))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		out = make([]catalog.Connection, 0, len(rows))
		for _, r := range rows {
			c := ConnectionOf(r, groups[deref(r.BrokerGroupID)])
			c.SharedPersonAllowed = allowed
			out = append(out, c)
		}
		return nil
	})
	return out, err
}

// Get returns a connection by id or label; not_found when there is none (or it was removed, unless ctx ends what kelso
// has there: core.IsWindingUp).
func (c *Connections) Get(ctx context.Context, wsp core.WorkspaceID, ref string) (catalog.Connection, error) {
	var out catalog.Connection
	err := c.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ConnectionGet(ctx, string(wsp), ref)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if len(rows) != 1 || rows[0].Status == catalog.StatusRemoved && !core.IsWindingUp(ctx) {
			return kelso.New(problem.NotFound, "connection")
		}
		gs, err := q.BrokerGroupGet(ctx, string(wsp), deref(rows[0].BrokerGroupID))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		var g *store.BrokerGroup
		if len(gs) == 1 {
			g = &gs[0]
		}
		out = ConnectionOf(rows[0], g)
		if rows[0].Scope == "shared" { // the setting matters only to a shared connection (catalog.PersonShared)
			if out.SharedPersonAllowed, err = q.WorkspaceSharedPersonAccounts(ctx, string(wsp)); err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
		}
		return nil
	})
	return out, err
}

func groupsOf(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (map[string]*store.BrokerGroup, error) {
	gs, err := q.BrokerGroupList(ctx, string(wsp))
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	m := make(map[string]*store.BrokerGroup, len(gs))
	for i := range gs {
		m[gs[i].ID] = &gs[i]
	}
	return m, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// ConnectionOf converts a connection row (and its broker group) to the catalog's view.
func ConnectionOf(r store.Connection, g *store.BrokerGroup) catalog.Connection {
	ref := core.ConnectionRef{ID: core.ConnectionID(r.ID), Label: r.Label, Connector: r.Connector, Scope: r.Scope,
		Broker: core.BrokerRef{Group: core.BrokerGroupID(deref(r.BrokerGroupID)), Assurance: "none"}}
	if r.Env != nil {
		ref.Env = *r.Env
	}
	if r.OwnerUserID != nil {
		ref.Owner = core.UserID(*r.OwnerUserID)
	}
	if g != nil {
		ref.Broker.Assurance = g.RequiredAssurance
		_ = json.Unmarshal(g.Labels, &ref.Broker.Labels)
	}
	var ceiling struct {
		Access       string   `json:"access"`
		Ops          []string `json:"ops"`
		Files        *string  `json:"files"`
		MaxFileBytes *uint64  `json:"max_file_bytes"`
		Roots        []string `json:"root_principals"`
	}
	if len(r.StoredCeiling) > 0 && json.Unmarshal(r.StoredCeiling, &ceiling) == nil {
		ref.Access = ceiling.Access
		if ceiling.Files != nil { // stored since the files fields; before, unknown
			ref.Ceiling = &core.CeilingFacts{Files: *ceiling.Files, MaxFileBytes: ceiling.MaxFileBytes, Ops: ceiling.Ops, Roots: ceiling.Roots}
		}
	}
	c := catalog.Connection{Ref: ref, Major: int(r.ConnectorMajor), Status: r.Status, Config: ConfigOf(r.Config),
		Scopes: r.CredentialScopes}
	if r.AccountID != nil {
		c.AccountID = *r.AccountID
		if r.AccountActsAs != nil {
			c.AccountID = *r.AccountActsAs
		}
	}
	c.Ref.AccountKey = accountKey(r, c.Config)
	if r.AccountKind != nil {
		c.AccountKind, c.Ref.AccountKind = *r.AccountKind, *r.AccountKind
	}
	return c
}

// accountKey is core.ConnectionRef.AccountKey. It takes the id the account is pinned by: the one the service's answers use
// (AccountActsAs) can change, or become known later, for the same account.
func accountKey(r store.Connection, config map[string]string) string {
	if deref(r.AccountID) == "" {
		return ""
	}
	b, err := json.Marshal([]any{r.Connector, r.AccountID, config}) // a map's keys are sorted
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ConfigOf flattens the stored config object to strings: strings as they are, anything else as its JSON.
func ConfigOf(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	var m map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &m) != nil {
		return out
	}
	for k, v := range m {
		var s string
		if json.Unmarshal(v, &s) == nil {
			out[k] = s
			continue
		}
		out[k] = string(v)
	}
	return out
}
