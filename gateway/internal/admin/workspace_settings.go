package admin

import (
	"context"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
)

// The workspace's settings. Its connection settings (14 Shared and personal connections): one, shared_person_accounts,
// whether a shared connection may hold a person's token. The catalog refuses such a connection's calls and watch
// deliveries while it is off (catalog.PersonShared); here it is read and changed, and the connection view, its health
// report and adoption apply it. Its limits (core.LimitSettings): the watches and subscriptions a principal or the
// workspace may hold, and the approvals (pending per principal, joiners per approval), each shown with its default and
// the principals near it, so the admin page highlights them before a client is refused. Raising an approval limit is a
// widening (core.LimitWidens): while the two-person rule holds it is held as kelso.settings.limits@1 for a second owner
// or admin, and runs when approved (limitsOp).

// GetWorkspaceSettings returns the workspace's settings.
func (a *Admin) GetWorkspaceSettings(ctx context.Context, _ gen.GetWorkspaceSettingsRequestObject) (gen.GetWorkspaceSettingsResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	var out gen.WorkspaceSettings
	if err := a.tx(ctx, func(q *store.Queries) (err error) {
		out, err = a.workspaceSettings(ctx, q, p)
		return err
	}); err != nil {
		return nil, err
	}
	return gen.GetWorkspaceSettings200JSONResponse(out), nil
}

// UpdateWorkspaceSettings changes the workspace's settings (the HTTP layer verified the step-up). Each change is
// audited with the value before and after (workspace.settings_changed); shared_person_accounts applies at each
// connection's next call, as the catalog reads the setting with the connection, and a limit at the next create it
// counts.
func (a *Admin) UpdateWorkspaceSettings(ctx context.Context, req gen.UpdateWorkspaceSettingsRequestObject) (gen.UpdateWorkspaceSettingsResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	// A workspace setting is an admin's (14 Roles), a user acting as themself: a member must not let shared
	// connections hold persons' tokens, nor raise the workspace's limits.
	if err := workspaceAdmin(p); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	limits, err := limitChanges(req.Body.Limits)
	if err != nil {
		return nil, err
	}
	var out gen.WorkspaceSettings
	var hold *limitsHold
	err = a.tx(ctx, func(q *store.Queries) error {
		// Whether the limits change widens is decided against the limits it replaces, read with the workspace's row
		// locked in this transaction, so a change another admin makes meanwhile can't turn it into an unheld raise.
		if len(limits) > 0 {
			was, err := a.lockLimits(ctx, q)
			if err != nil {
				return err
			}
			if hold, err = a.needsHold(ctx, q, was, limits, req.Body.SharedPersonAccounts != nil); err != nil || hold != nil {
				return err
			}
			if err := a.writeLimits(ctx, q, p.ID, was, limits, ""); err != nil {
				return err
			}
		}
		if err := a.setSharedPersonAccounts(ctx, q, p, req.Body.SharedPersonAccounts); err != nil {
			return err
		}
		var err error
		out, err = a.workspaceSettings(ctx, q, p)
		return err
	})
	if err != nil {
		return nil, err
	}
	if hold != nil {
		return nil, a.holdLimits(ctx, p, limits, *hold)
	}
	return gen.UpdateWorkspaceSettings200JSONResponse(out), nil
}

// setSharedPersonAccounts changes shared_person_accounts to *to (nil or the same value changes nothing).
func (a *Admin) setSharedPersonAccounts(ctx context.Context, q *store.Queries, p core.Principal, to *bool) error {
	was, err := q.WorkspaceSharedPersonAccounts(ctx, string(a.cfg.Workspace))
	if err != nil {
		return internal(err)
	}
	if to == nil || *to == was {
		return nil
	}
	n, err := q.WorkspaceSetSharedPersonAccounts(ctx, *to, string(a.cfg.Workspace))
	if err != nil {
		return internal(err)
	}
	if n != 1 {
		return kelso.New(problem.NotFound, "workspace")
	}
	return a.audit(ctx, q, "workspace.settings_changed", p.ID, map[string]any{
		"setting": "shared_person_accounts", "from": was, "to": *to})
}

// limitChange is one limit setting a request changes: to 0 puts it back to its default.
type limitChange struct {
	setting string
	to      int
}

// limitChanges checks a request's limits: each 0 (the default) to core.MaxLimitSetting.
func limitChanges(u *gen.WorkspaceLimitsUpdate) ([]limitChange, error) {
	if u == nil {
		return nil, nil
	}
	var out []limitChange
	for _, c := range []struct {
		setting string
		v       *int
	}{
		{core.SettingWatchesPerPrincipal, u.WatchesPerPrincipal},
		{core.SettingWatchesPerWorkspace, u.WatchesPerWorkspace},
		{core.SettingSubscriptionsPerPrincipal, u.SubscriptionsPerPrincipal},
		{core.SettingSubscriptionsPerWorkspace, u.SubscriptionsPerWorkspace},
		{core.SettingPendingApprovals, u.PendingApprovalsPerPrincipal},
		{core.SettingJoinersPerApproval, u.JoinersPerApproval},
	} {
		if c.v == nil {
			continue
		}
		if *c.v < 0 || *c.v > core.MaxLimitSetting {
			return nil, kelso.New(problem.InvalidInput, "limits."+c.setting)
		}
		out = append(out, limitChange{c.setting, *c.v})
	}
	return out, nil
}

// lockLimits reads the workspace's limit settings with its row locked until the transaction ends.
func (a *Admin) lockLimits(ctx context.Context, q *store.Queries) (core.LimitSettings, error) {
	rows, err := q.WorkspaceLockLimits(ctx, string(a.cfg.Workspace))
	if err != nil {
		return core.LimitSettings{}, internal(err)
	}
	if len(rows) == 0 {
		return core.LimitSettings{}, kelso.New(problem.NotFound, "workspace")
	}
	return core.LimitSettingsOf(store.WorkspaceLimitsRow(rows[0])), nil
}

// writeLimits replaces the settings was (read under lockLimits) with changes applied, by by, auditing each change of
// the value in force or of whether it is set. approval names the held change that runs them, if any.
func (a *Admin) writeLimits(ctx context.Context, q *store.Queries, by core.PrincipalID, was core.LimitSettings, changes []limitChange, approval core.ApprovalID) error {
	now := was
	for _, c := range changes {
		*now.Field(c.setting) = c.to
	}
	if now == was {
		return nil
	}
	n, err := q.WorkspaceSetLimits(ctx, store.WorkspaceSetLimitsParams{WorkspaceID: string(a.cfg.Workspace),
		WatchesPerPrincipal: setValue(now.WatchesPerPrincipal), WatchesPerWorkspace: setValue(now.WatchesPerWorkspace),
		SubscriptionsPerPrincipal:    setValue(now.SubscriptionsPerPrincipal),
		SubscriptionsPerWorkspace:    setValue(now.SubscriptionsPerWorkspace),
		PendingApprovalsPerPrincipal: setValue(now.PendingApprovals), JoinersPerApproval: setValue(now.JoinersPerApproval)})
	if err != nil {
		return internal(err)
	}
	if n != 1 {
		return kelso.New(problem.NotFound, "workspace")
	}
	from, to := was.Or(core.LimitSettingDefaults), now.Or(core.LimitSettingDefaults)
	for _, c := range changes {
		if *was.Field(c.setting) == c.to {
			continue
		}
		f := map[string]any{"setting": c.setting, "from": *from.Field(c.setting), "to": *to.Field(c.setting),
			"default": c.to == 0}
		if approval != "" {
			f["approval"] = string(approval)
		}
		if err := a.audit(ctx, q, "workspace.settings_changed", by, f); err != nil {
			return err
		}
	}
	return nil
}

// setValue is a limit's column value: NULL for the default.
func setValue(v int) *int32 {
	if v <= 0 {
		return nil
	}
	n := int32(v) //nolint:gosec // at most core.MaxLimitSetting
	return &n
}

// workspaceSettings is the settings as the API shows them to p: the workspace's, its limits with their use, and the
// gateway's check timeout (read-only), which the admin page's Check now waits on, plus a margin.
func (a *Admin) workspaceSettings(ctx context.Context, q *store.Queries, p core.Principal) (gen.WorkspaceSettings, error) {
	on, err := q.WorkspaceSharedPersonAccounts(ctx, string(a.cfg.Workspace))
	if err != nil {
		return gen.WorkspaceSettings{}, internal(err)
	}
	limits, err := a.workspaceLimits(ctx, q, p)
	if err != nil {
		return gen.WorkspaceSettings{}, err
	}
	ms := max(1, int(a.checkTimeout().Milliseconds())) // a sub-millisecond --check-timeout still shows as a timeout
	return gen.WorkspaceSettings{SharedPersonAccounts: on, CheckTimeoutMs: &ms, Limits: &limits}, nil
}

// workspaceLimits is each limit setting with its value in force, its default and its use: the workspace's count, or
// the largest principal's with the principals at four fifths of the value or past it. Who holds how many watches
// and subscriptions is a workspace admin's to see: the settings are readable with admin:personal_connections too
// (a member's), and such a caller sees the per-principal use of their own chain root alone.
func (a *Admin) workspaceLimits(ctx context.Context, q *store.Queries, p core.Principal) ([]gen.WorkspaceLimit, error) {
	set, err := core.ReadLimitSettings(ctx, q, a.cfg.Workspace)
	if err != nil {
		return nil, internal(err)
	}
	wsp := string(a.cfg.Workspace)
	root := ""
	if workspaceAdmin(p) != nil {
		root = string(p.Root())
	}
	watches, err := q.WatchCountWorkspace(ctx, wsp)
	if err != nil {
		return nil, internal(err)
	}
	subs, err := q.SubCountWorkspace(ctx, wsp)
	if err != nil {
		return nil, internal(err)
	}
	var watchTop, subTop []gen.LimitUsage
	wt, err := q.WatchOwnersTop(ctx, wsp, root)
	if err != nil {
		return nil, internal(err)
	}
	for _, r := range wt {
		watchTop = append(watchTop, limitUsage(r.RootPrincipalID, r.Client, r.Watches))
	}
	st, err := q.SubOwnersTop(ctx, wsp, root)
	if err != nil {
		return nil, internal(err)
	}
	for _, r := range st {
		subTop = append(subTop, limitUsage(r.RootPrincipalID, r.Client, r.Subscriptions))
	}
	now := a.now()
	var pendingTop []gen.LimitUsage
	pt, err := q.ApprovalPendingTop(ctx, wsp, now, root)
	if err != nil {
		return nil, internal(err)
	}
	for _, r := range pt {
		pendingTop = append(pendingTop, limitUsage(r.RequesterLeaf, "", r.Pending))
	}
	joiners, err := q.ApprovalJoinersMost(ctx, wsp, now, root)
	if err != nil {
		return nil, internal(err)
	}
	value, def := set.Or(core.LimitSettingDefaults), core.LimitSettingDefaults
	one := func(setting string, used int, top []gen.LimitUsage, perPrincipal bool) gen.WorkspaceLimit {
		v := *value.Field(setting)
		l := gen.WorkspaceLimit{Setting: gen.WorkspaceLimitSetting(setting), Value: v, Default: *def.Field(setting),
			Set: ptr(*set.Field(setting) > 0), NearAt: core.NearLimit(v), Used: used}
		if perPrincipal {
			near := []gen.LimitUsage{}
			for _, u := range top {
				if u.Count >= l.NearAt {
					near = append(near, u)
				}
			}
			if len(top) > 0 {
				l.Used = top[0].Count
			}
			l.Near = &near
		}
		return l
	}
	return []gen.WorkspaceLimit{
		one(core.SettingWatchesPerPrincipal, 0, watchTop, true),
		one(core.SettingWatchesPerWorkspace, int(watches), nil, false),
		one(core.SettingSubscriptionsPerPrincipal, 0, subTop, true),
		one(core.SettingSubscriptionsPerWorkspace, int(subs), nil, false),
		one(core.SettingPendingApprovals, 0, pendingTop, true),
		one(core.SettingJoinersPerApproval, int(joiners), nil, false),
	}, nil
}

func limitUsage(root, client string, n int32) gen.LimitUsage {
	return gen.LimitUsage{Principal: root, Client: nonEmpty(client), Count: int(n)}
}

// workspaceAdmin checks that the caller is a user acting as themself with the admin or owner role.
func workspaceAdmin(p core.Principal) error {
	if p.Kind != ids.KindUser || p.ID != p.Root() || p.App != "" ||
		!slices.Contains(p.Roles, "admin") && !slices.Contains(p.Roles, "owner") {
		return kelso.New(problem.LevelRequired, "an admin or owner changes the workspace settings")
	}
	return nil
}

// sharedPersonAllowed reads the workspace's shared_person_accounts in the caller's transaction.
func (a *Admin) sharedPersonAllowed(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (bool, error) {
	on, err := q.WorkspaceSharedPersonAccounts(ctx, string(wsp))
	return on, internal(err)
}

// kindOf is a connection's effective account kind: the one its connector's manifest fixes for every account
// (Telegram's bots), else the probe's ("" when unknown); kinds says whether the manifest declares kinds at all.
func (a *Admin) kindOf(c store.Connection) (kinds bool, kind string) {
	m, ok := a.cfg.Registry.Manifest(c.Connector, int(c.ConnectorMajor))
	if ok && m.Account != nil {
		if k := m.Account.Kind.Fixed(); k != "" {
			return true, k
		}
	}
	if c.AccountKind != nil {
		kind = *c.AccountKind
	}
	return ok && catalog.DeclaresKinds(m), kind
}

// personShared reports whether the catalog refuses c as a shared connection holding a person's token (an
// account of unknown kind counts as a person where the connector declares kinds).
func (a *Admin) personShared(c store.Connection, allowed bool) bool {
	return a.personSharedAs(c, c.Scope, allowed)
}

// personSharedAs is personShared for c in scope (adoption asks before the scope changes).
func (a *Admin) personSharedAs(c store.Connection, scope string, allowed bool) bool {
	kinds, kind := a.kindOf(c)
	return catalog.PersonShared(scope, kinds, c.AccountID != nil && *c.AccountID != "", kind, allowed)
}

// withPersonShared marks the views of connections the catalog refuses as shared person accounts
// (Connection.person_token_shared), from one read of the setting.
func (a *Admin) withPersonShared(ctx context.Context, rows []store.Connection, items []gen.Connection) error {
	byID := map[string]store.Connection{}
	for _, c := range rows {
		if c.Scope == "shared" {
			byID[c.ID] = c
		}
	}
	if len(byID) == 0 {
		return nil
	}
	var allowed bool
	if err := a.tx(ctx, func(q *store.Queries) (err error) {
		allowed, err = a.sharedPersonAllowed(ctx, q, a.cfg.Workspace)
		return err
	}); err != nil {
		return err
	}
	for i := range items {
		if c, ok := byID[items[i].Id]; ok && a.personShared(c, allowed) {
			items[i].PersonTokenShared = ptr(true)
		}
	}
	return nil
}
