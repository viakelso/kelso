package admin

import (
	"context"
	"slices"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
)

// SystemConnectionState is the system event that announces a change of a connection's state (13 Events): data
// names the connection, its label, the new state and the previous one; never content.
const SystemConnectionState = "connection.state.changed"

// connectionState is what a client app can expect of a connection (OpenAPI ConnectionState), from its health report:
// the report's credential and broker verdicts, reduced to the few cases an app shows differently. A failed call that
// names one item (a 403 on one repository: source_forbidden) is that call's error, not the connection's state.
func connectionState(c store.Connection, r gen.ConnectionHealthReport) gen.ConnectionState {
	has := func(code gen.ConnectionHealthIssueCode) bool {
		return slices.ContainsFunc(r.Issues, func(i gen.ConnectionHealthIssue) bool { return i.Code == code })
	}
	switch {
	case c.Status == "removed":
		return gen.ConnectionStateRemoved
	case c.Status == "pending" || c.Status == "disabled":
		return gen.ConnectionStateUnavailable
	case has(gen.ConnectionHealthIssueCodeSignInExpired):
		return gen.ConnectionStateSignInExpired
	case has(gen.ConnectionHealthIssueCodeCredentialMissing):
		return gen.ConnectionStateDisconnected
	case has(gen.ConnectionHealthIssueCodeCredentialRejected), has(gen.ConnectionHealthIssueCodeAccountMismatch):
		return gen.ConnectionStateNoAccess
	case has(gen.ConnectionHealthIssueCodeBrokerUnassigned), has(gen.ConnectionHealthIssueCodeBrokerOffline),
		has(gen.ConnectionHealthIssueCodePersonTokenShared):
		return gen.ConnectionStateUnavailable
	case r.Credential.State == gen.ConnectionHealthCredentialStateOk:
		return gen.ConnectionStateOk
	}
	return gen.ConnectionStateUnchecked
}

// withStates sets the state of each listed connection, rows, from one read of their health sources.
func (a *Admin) withStates(ctx context.Context, rows []store.Connection, items []gen.Connection) error {
	if len(items) == 0 {
		return nil
	}
	managed := a.managed(ctx, string(a.cfg.Workspace))
	var hs healthSources
	if err := a.tx(ctx, func(q *store.Queries) (err error) {
		hs, err = a.healthSources(ctx, q, a.cfg.Workspace, managed, rows...)
		return err
	}); err != nil {
		return err
	}
	byID := map[string]store.Connection{}
	for _, c := range rows {
		byID[c.ID] = c
	}
	now := a.now()
	for i := range items {
		if c, ok := byID[items[i].Id]; ok {
			in := hs.input(a, c, now)
			st := connectionState(c, report(in))
			items[i].State = &st
			in.tellHost(&items[i])
		}
	}
	return nil
}

// stateChange is one announced change.
type stateChange struct {
	conn     store.Connection
	state    gen.ConnectionState
	previous string
	apps     []store.AppConsentsForConnectionRow
}

// SweepConnectionStates computes every connection's state and announces each change since the last sweep with
// connection.state.changed (13 Events). The announced state is kept on the connection (app_state) and changed only
// from the value this sweep read, so of several gateway instances only one announces a change. A connection's first
// state is recorded without an announcement: a client app learns it from GET /v1/connections. The gateway's background
// work runs it within a minute of what may change a state, and the admin actions that change a state (a check, a new credential or sign-in, a disable or a
// removal) run it right after over the connections they touched (stateScope). It returns how many changes it
// announced.
func (a *Admin) SweepConnectionStates(ctx context.Context, wsp core.WorkspaceID) (int, error) {
	return a.sweepStates(ctx, wsp, allStates)
}

// stateScope is which connections a sweep looks at: every one (the serve loop), the listed ones, or a broker's.
type stateScope struct {
	all    bool
	conns  []string
	broker string
}

// allStates sweeps every connection.
var allStates = stateScope{all: true}

// connStates sweeps the listed connections (an action on them, a probe's outcome).
func connStates(ids ...string) stateScope { return stateScope{conns: ids} }

// brokerStates sweeps the connections a broker serves (its approval, revocation or move).
func brokerStates(id string) stateScope { return stateScope{broker: id} }

// rows reads the connections of the scope, removed ones included for the listed ones and the full sweep.
func (s stateScope) rows(ctx context.Context, q *store.Queries, wsp string) ([]store.Connection, error) {
	switch {
	case s.all:
		return q.ConnectionListWithRemoved(ctx, wsp)
	case s.broker != "":
		return q.ConnectionsOfBroker(ctx, wsp, s.broker)
	}
	var out []store.Connection
	for _, id := range s.conns {
		rows, err := q.ConnectionGet(ctx, wsp, id)
		if err != nil {
			return nil, err
		}
		for _, c := range rows {
			if c.ID == id { // by id only, never a label that happens to equal it
				out = append(out, c)
			}
		}
	}
	return out, nil
}

// sweepStates is SweepConnectionStates over the connections of scope.
func (a *Admin) sweepStates(ctx context.Context, wsp core.WorkspaceID, scope stateScope) (int, error) {
	managed := a.managed(ctx, string(wsp))
	var changes []stateChange
	err := a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		changes = changes[:0]
		rows, err := scope.rows(ctx, q, string(wsp))
		if err != nil {
			return internal(err)
		}
		if len(rows) == 0 {
			return nil
		}
		// One connection reads only its own health sources; a broker's or every connection reads them all at once.
		var one []store.Connection
		if len(rows) == 1 {
			one = rows
		}
		hs, err := a.healthSources(ctx, q, wsp, managed, one...)
		if err != nil {
			return err
		}
		now := a.now()
		var next []stateChange
		var changed []string
		for _, c := range rows {
			ch := stateChange{conn: c, state: connectionState(c, report(hs.input(a, c, now)))}
			if c.AppState != nil {
				ch.previous = *c.AppState
			}
			if ch.previous != string(ch.state) {
				next, changed = append(next, ch), append(changed, c.ID)
			}
		}
		if len(next) == 0 {
			return nil
		}
		if _, err := q.ConnectionLockAll(ctx, string(wsp), changed); err != nil {
			return internal(err)
		}
		for _, ch := range next {
			c := ch.conn
			n, err := q.ConnectionSetAppState(ctx, string(ch.state), string(wsp), c.ID, c.AppState)
			if err != nil {
				return internal(err)
			}
			if n == 0 || c.AppState == nil {
				continue // another instance announced it, or the first state, recorded silently
			}
			apps, err := q.AppConsentsForConnection(ctx, string(wsp), c.ID)
			if err != nil {
				return internal(err)
			}
			ch.apps = apps
			changes = append(changes, ch)
		}
		return nil
	})
	if err != nil || a.cfg.Events == nil {
		return len(changes), err
	}
	for _, ch := range changes {
		ctx, cancel := audit.Outlive(ctx)
		_ = a.cfg.Events.System(ctx, wsp, stateAudience(ch.conn, ch.apps),
			SystemConnectionState, ch.conn.ID, map[string]any{"connection": ch.conn.ID, "label": ch.conn.Label,
				"state": string(ch.state), "previous": ch.previous})
		cancel()
	}
	return len(changes), nil
}

// changed follows an admin change that alters what catalogs show or a connection's state: the MCP surface re-reads
// (Config.CatalogChanged) and the states of the connections it touched are swept.
func (a *Admin) changed(ctx context.Context, scope stateScope) {
	a.cfg.CatalogChanged()
	a.refreshStates(ctx, a.cfg.Workspace, scope)
}

// refreshStates runs the sweep over scope after an admin action; its errors are logged, never the action's.
func (a *Admin) refreshStates(ctx context.Context, wsp core.WorkspaceID, scope stateScope) {
	ctx, cancel := audit.Outlive(ctx)
	defer cancel()
	if _, err := a.sweepStates(ctx, wsp, scope); err != nil && a.cfg.Log != nil {
		a.cfg.Log.Warn("connection state sweep", "err", err.Error())
	}
}

// stateAudience is who receives a connection's state change: the subscriptions of users who may see it (any user for
// a shared connection, its owner for a personal one) owned by the user's own clients (web session, kelso's clients,
// personal tokens), and those of an app only when that user's consent leaves the connection ticked. Agents'
// subscriptions don't get it: a token's connection limits aren't known per subscription.
func stateAudience(c store.Connection, consents []store.AppConsentsForConnectionRow) core.Audience {
	apps := map[[2]string]bool{}
	for _, x := range consents {
		apps[[2]string{x.UserID, x.AppID}] = true
	}
	personal := c.Scope == "personal"
	return core.Audience{Reach: func(root core.PrincipalID, client string) bool {
		if root.Kind() != ids.KindUser || (personal && (c.OwnerUserID == nil || *c.OwnerUserID != string(root))) {
			return false
		}
		switch core.PrincipalID(client).Kind() {
		case ids.KindApp:
			return apps[[2]string{string(root), client}]
		case ids.KindAgent:
			return false
		}
		return true
	}}
}
